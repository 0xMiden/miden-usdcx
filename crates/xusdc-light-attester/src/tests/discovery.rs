//! Authenticated sequential discovery and loop-boundary tests.

use miden_protocol::account::AccountId;
use miden_protocol::block::{BlockBody, BlockHeader, BlockNumber, BlockSignatures, SignedBlock};
use miden_protocol::note::{Note, NoteAttachment, NoteAttachments, NoteType};
use miden_protocol::transaction::OrderedTransactionHeaders;
use miden_protocol::{Felt, Word};
use miden_standards::note::{BurnNote, NetworkAccountTarget, NoteExecutionHint, P2idNote};
use tokio_util::sync::CancellationToken;

use crate::attester::{Attester, DiscoverError};
use crate::burn::{BurnCandidate, DiscoveredBurn};
use crate::chain::ScanLimits;
use crate::config::Config;
use crate::store::{Store, TrustedAnchor, CONFLICT, INVALID};

use super::startup::{start as start_attester, TestArgs};
use super::support::{
    development_pair, faucet_account_id, note, ready_circle, saved_checkpoint, scan_limits,
    test_note, transaction, BlockFactory, ChainControls, TestChain,
};

const OTHER_ACCOUNT_ID: &str = "0x9b405fd9fe431bd1135a292de098cb";
pub(super) fn test_args(
    tempdir: &tempfile::TempDir,
    anchor: &SignedBlock,
    finality_depth: u32,
) -> TestArgs {
    let mut args = TestArgs::new(tempdir);
    args.replace("--request-timeout", "100ms");
    args.replace("--poll-interval", "100ms");
    args.replace("--faucet-account-id", faucet_account_id().to_hex());
    // The tests deploy the faucet at their anchor.
    args.replace(
        "--faucet-deployment-block",
        anchor.header().block_num().as_u32().to_string(),
    );
    args.replace(
        "--trusted-anchor-block",
        anchor.header().block_num().as_u32().to_string(),
    );
    args.replace(
        "--trusted-anchor-commitment",
        anchor.header().commitment().to_hex(),
    );
    args.replace(
        "--minimum-finality-depth-blocks",
        finality_depth.to_string(),
    );
    args.replace("--store-path", tempdir.path().join("state.sqlite3"));
    args
}

pub(super) fn test_config(
    tempdir: &tempfile::TempDir,
    anchor: &SignedBlock,
    finality_depth: u32,
) -> Config {
    test_args(tempdir, anchor, finality_depth).load()
}

pub(super) async fn start(
    tempdir: &tempfile::TempDir,
    blocks: Vec<SignedBlock>,
    scan_limits: ScanLimits,
) -> (Attester, ChainControls) {
    let anchor = blocks[0].clone();
    let config = test_config(tempdir, &anchor, 1);
    let (chain, controls) = TestChain::new(blocks, scan_limits);
    let attester = start_attester(config, chain, ready_circle()).await.unwrap();
    (attester, controls)
}

/// Saves every authenticated block, matches faucet burns to public stock notes, and selects
/// ready burns only when both the saved chain and proof-lag height allow withdrawal.
#[tokio::test]
async fn burns_are_discovered_safely() {
    let mut factory = BlockFactory::new();
    factory.push(Vec::new(), Vec::new());

    factory.push(Vec::new(), Vec::new());

    let burn_one = note(BurnNote::script(), NoteType::Public, 7, 2);
    let burn_two = note(BurnNote::script(), NoteType::Public, 8, 3);
    let private_burn = note(BurnNote::script(), NoteType::Private, 9, 4);
    let spoofed_tag = note(
        P2idNote::script(),
        NoteType::Public,
        miden_usdcx::note::xreserve_burn::FIXED_XUSDC_BURN_TAG,
        5,
    );
    let wrong_target = {
        let burn = note(BurnNote::script(), NoteType::Public, 9, 50);
        let (assets, metadata, recipient, attachments) =
            burn.public_note.unwrap().into_note().into_parts();
        test_note(Note::with_attachments(
            assets,
            metadata.into_partial_metadata(),
            recipient,
            NoteAttachments::new(vec![
                NoteAttachment::from(
                    NetworkAccountTarget::new(
                        AccountId::from_hex(OTHER_ACCOUNT_ID).unwrap(),
                        NoteExecutionHint::Always,
                    )
                    .unwrap(),
                ),
                attachments.get(1).unwrap().clone(),
            ])
            .unwrap(),
        ))
    };
    let missing_withdrawal = {
        let burn = note(BurnNote::script(), NoteType::Public, 9, 51);
        let (assets, metadata, recipient, attachments) =
            burn.public_note.unwrap().into_note().into_parts();
        test_note(Note::with_attachments(
            assets,
            metadata.into_partial_metadata(),
            recipient,
            NoteAttachments::new(vec![attachments.get(0).unwrap().clone()]).unwrap(),
        ))
    };
    let malformed_payload = {
        let burn = note(BurnNote::script(), NoteType::Public, 9, 52);
        let (assets, metadata, recipient, attachments) =
            burn.public_note.unwrap().into_note().into_parts();
        let withdrawal = attachments.get(1).unwrap();
        let mut words = withdrawal.content().as_words().to_vec();
        words[0][1] = Felt::ONE;
        test_note(Note::with_attachments(
            assets,
            metadata.into_partial_metadata(),
            recipient,
            NoteAttachments::new(vec![
                attachments.get(0).unwrap().clone(),
                NoteAttachment::with_words(withdrawal.attachment_scheme(), words).unwrap(),
            ])
            .unwrap(),
        ))
    };
    factory.push(
        vec![
            burn_one.output.clone(),
            burn_two.output.clone(),
            private_burn.output,
            spoofed_tag.output,
            wrong_target.output,
            missing_withdrawal.output,
            malformed_payload.output.clone(),
        ],
        Vec::new(),
    );

    factory.push(
        Vec::new(),
        vec![transaction(
            AccountId::from_hex(OTHER_ACCOUNT_ID).unwrap(),
            &[burn_one.nullifier],
        )],
    );

    let later_burn = note(BurnNote::script(), NoteType::Public, 10, 6);
    let erased = note(BurnNote::script(), NoteType::Public, 11, 7);
    let consuming_tx = transaction(
        faucet_account_id(),
        &[
            burn_one.nullifier,
            burn_two.nullifier,
            erased.nullifier,
            malformed_payload.nullifier,
        ],
    );
    factory.push(vec![later_burn.output], vec![consuming_tx]);
    factory.push(
        Vec::new(),
        vec![transaction(faucet_account_id(), &[later_burn.nullifier])],
    );
    let pending = note(BurnNote::script(), NoteType::Public, 12, 9);
    factory.push(vec![pending.output], Vec::new());

    let tempdir = tempfile::tempdir().unwrap();
    let (mut attester, controls) = start(&tempdir, factory.blocks(), scan_limits(6, 4)).await;
    attester.discover_burns().await.unwrap();

    assert_eq!(
        *controls.requests.lock().unwrap(),
        (0u32..=6).map(BlockNumber::from).collect::<Vec<_>>()
    );
    assert_eq!(*controls.scan_limit_requests.lock().unwrap(), 1);
    assert_eq!(
        saved_checkpoint(&attester.store).block_num(),
        BlockNumber::from(6u32)
    );

    let candidates = attester.store.candidates().unwrap();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].note_id(), pending.id);
    assert_eq!(candidates[0].note(), &pending.public_note.unwrap());

    assert_eq!(attester.store.discovered_burns().unwrap().len(), 3);
    assert!(!attester
        .store
        .discovered_burns()
        .unwrap()
        .iter()
        .any(|burn| burn.note_id() == malformed_payload.id));
    let mut burns = attester
        .store
        .burns_ready_for_withdrawal(BlockNumber::from(4u32), 1)
        .unwrap();
    burns.sort_by_key(DiscoveredBurn::note_id);
    assert_eq!(burns.len(), 2);
    assert_eq!(
        burns
            .iter()
            .map(DiscoveredBurn::note_id)
            .collect::<Vec<_>>(),
        {
            let mut ids = vec![burn_one.id, burn_two.id];
            ids.sort();
            ids
        }
    );
    for original in [burn_one, burn_two] {
        let saved = burns
            .iter()
            .find(|burn| burn.note_id() == original.id)
            .unwrap();
        assert_eq!(saved.note(), &original.public_note.unwrap());
    }

    drop(attester);
    let (mut attester, restart_controls) =
        start(&tempdir, factory.blocks(), scan_limits(6, 5)).await;
    assert_eq!(
        *restart_controls.requests.lock().unwrap(),
        [BlockNumber::GENESIS, BlockNumber::from(6u32)]
    );
    attester.discover_burns().await.unwrap();
    assert_eq!(
        *restart_controls.requests.lock().unwrap(),
        [
            BlockNumber::GENESIS,
            BlockNumber::from(6u32),
            BlockNumber::from(6u32)
        ]
    );
    assert_eq!(
        saved_checkpoint(&attester.store).block_num(),
        BlockNumber::from(6u32)
    );
    assert_eq!(attester.store.candidates().unwrap().len(), 1);
    let burns = attester
        .store
        .burns_ready_for_withdrawal(BlockNumber::from(5u32), 1)
        .unwrap();
    assert_eq!(burns.len(), 3);
    assert!(burns.iter().any(|burn| burn.note_id() == later_burn.id));

    let burn_at_anchor = note(BurnNote::script(), NoteType::Public, 12, 8);
    let mut factory = BlockFactory::new();
    factory.push(vec![burn_at_anchor.output], Vec::new());
    let anchor_consumption = transaction(faucet_account_id(), &[burn_at_anchor.nullifier]);
    factory.push(Vec::new(), vec![anchor_consumption]);
    factory.push(Vec::new(), Vec::new());
    let tempdir = tempfile::tempdir().unwrap();
    let (mut attester, _) = start(&tempdir, factory.blocks(), scan_limits(2, 1)).await;
    attester.discover_burns().await.unwrap();
    assert_eq!(
        attester
            .store
            .discovered_burns()
            .unwrap()
            .iter()
            .map(DiscoveredBurn::note_id)
            .collect::<Vec<_>>(),
        [burn_at_anchor.id]
    );

    // A burn at block 2 needs verified block 4 for depth 2, regardless of reported heights.
    let mut factory = BlockFactory::new();
    factory.push(Vec::new(), Vec::new());
    let burn = note(BurnNote::script(), NoteType::Public, 1, 10);
    factory.push(vec![burn.output], Vec::new());
    factory.push(
        Vec::new(),
        vec![transaction(faucet_account_id(), &[burn.nullifier])],
    );
    factory.push(Vec::new(), Vec::new());
    factory.push(Vec::new(), Vec::new());
    let tempdir = tempfile::tempdir().unwrap();
    let config = test_config(&tempdir, &factory.blocks()[0], 2);
    let (chain, controls) = TestChain::new(factory.blocks(), scan_limits(3, 3));
    let mut attester = start_attester(config, chain, ready_circle()).await.unwrap();
    attester.discover_burns().await.unwrap();
    assert_eq!(attester.store.discovered_burns().unwrap().len(), 1);
    for (proof_lag, depth) in [(3u32, 2), (3, 4), (1, 1)] {
        assert!(attester
            .store
            .burns_ready_for_withdrawal(proof_lag.into(), depth)
            .unwrap()
            .is_empty());
    }
    assert_eq!(
        attester
            .store
            .burns_ready_for_withdrawal(2u32.into(), 1)
            .unwrap()
            .len(),
        1
    );
    controls.requests.lock().unwrap().clear();
    *controls.scan_limits.lock().unwrap() = scan_limits(4, 4);
    attester.discover_burns().await.unwrap();
    assert_eq!(
        *controls.requests.lock().unwrap(),
        [BlockNumber::from(4u32)]
    );
    let ready = attester
        .store
        .burns_ready_for_withdrawal(2u32.into(), 2)
        .unwrap();
    assert_eq!(ready.len(), 1);
    assert_eq!(ready[0].note_id(), burn.id);
}

/// Proves candidate insertion, burn promotion and the checkpoint share one transaction, including
/// when repeated consumption evidence rolls the batch back.
#[test]
fn burns_and_scan_position_are_saved_together() {
    let mut factory = BlockFactory::new();
    let anchor = factory.push(Vec::new(), Vec::new());
    let child = factory.push(Vec::new(), Vec::new());
    let tempdir = tempfile::tempdir().unwrap();
    let path = tempdir.path().join("state.sqlite3");
    let trusted_anchor = TrustedAnchor {
        block_num: BlockNumber::GENESIS,
        commitment: anchor.header().commitment(),
    };
    let mut store = Store::open_or_create(&path, faucet_account_id(), trusted_anchor).unwrap();

    let burn_note = note(BurnNote::script(), NoteType::Public, 1, 20);
    let candidate = BurnCandidate::new(
        burn_note.public_note.clone().unwrap(),
        BlockNumber::GENESIS,
        faucet_account_id(),
    )
    .unwrap();
    let after_anchor = anchor.header().clone();
    let after_child = child.header().clone();
    assert!(store
        .burns_ready_for_withdrawal(BlockNumber::MAX, 0)
        .unwrap()
        .is_empty());
    store
        .save_scan_progress(std::slice::from_ref(&candidate), &[], &after_anchor)
        .unwrap();

    let second_note = note(BurnNote::script(), NoteType::Public, 2, 21);
    let second_candidate = BurnCandidate::new(
        second_note.public_note.unwrap(),
        BlockNumber::from(1u32),
        faucet_account_id(),
    )
    .unwrap();
    let burn = candidate.clone().into_discovered(BlockNumber::from(1u32));
    let conflicting_burn = DiscoveredBurn::new(
        burn.note().clone(),
        burn.creation_block(),
        burn.consumption_block(),
        faucet_account_id(),
    )
    .unwrap();

    // A second consumption of the note cannot be recorded beside the first. The candidate inserted in
    // the same batch and the first promotion roll back with it.
    assert_eq!(
        store
            .save_scan_progress(
                std::slice::from_ref(&second_candidate),
                &[burn.clone(), conflicting_burn],
                &after_child,
            )
            .unwrap_err()
            .to_string(),
        CONFLICT
    );
    assert_eq!(saved_checkpoint(&store), after_anchor.clone());
    assert_eq!(store.candidates().unwrap(), vec![candidate.clone()]);
    assert!(store.discovered_burns().unwrap().is_empty());

    store
        .save_scan_progress(&[], std::slice::from_ref(&burn), &after_child)
        .unwrap();
    assert_eq!(saved_checkpoint(&store), after_child.clone());
    assert!(store.candidates().unwrap().is_empty());
    assert_eq!(store.discovered_burns().unwrap(), vec![burn.clone()]);

    assert_eq!(
        store
            .save_scan_progress(
                std::slice::from_ref(&candidate),
                std::slice::from_ref(&burn),
                &after_child,
            )
            .unwrap_err()
            .to_string(),
        CONFLICT
    );
    assert_eq!(saved_checkpoint(&store), after_child.clone());
    assert_eq!(store.discovered_burns().unwrap(), vec![burn.clone()]);
    assert!(store.candidates().unwrap().is_empty());
    assert_eq!(
        store
            .burns_ready_for_withdrawal(BlockNumber::MAX, 0)
            .unwrap(),
        std::slice::from_ref(&burn)
    );

    drop(store);
    let store = Store::open_or_create(&path, faucet_account_id(), trusted_anchor).unwrap();
    assert_eq!(store.discovered_burns().unwrap(), vec![burn.clone()]);
    let reopened = &store.discovered_burns().unwrap()[0];
    assert_eq!(reopened.note_id(), burn.note_id());
    assert_eq!(reopened.note(), burn.note());
    assert_eq!(reopened.items(), burn.items());
    assert_eq!(reopened.amount(), burn.amount());
    assert_eq!(saved_checkpoint(&store), after_child);
    assert_eq!(
        store
            .burns_ready_for_withdrawal(BlockNumber::MAX, 0)
            .unwrap(),
        std::slice::from_ref(&burn)
    );
    drop(store);

    let changed_anchor = TrustedAnchor {
        commitment: Word::empty(),
        ..trusted_anchor
    };
    assert_eq!(
        Store::open_or_create(&path, faucet_account_id(), changed_anchor,)
            .err()
            .unwrap()
            .to_string(),
        "configured trusted anchor differs from the store"
    );

    let connection = rusqlite::Connection::open(&path).unwrap();
    connection
        .execute("UPDATE burns SET note = x'00'", [])
        .unwrap();
    drop(connection);
    assert_eq!(
        Store::open_or_create(&path, faucet_account_id(), trusted_anchor,)
            .err()
            .unwrap()
            .to_string(),
        INVALID
    );

    // The saved header is the next run's trust base, so one that does not decode blocks startup.
    let connection = rusqlite::Connection::open(&path).unwrap();
    connection
        .execute("UPDATE attester_state SET checkpoint = x''", [])
        .unwrap();
    drop(connection);
    assert_eq!(
        Store::open_or_create(&path, faucet_account_id(), trusted_anchor,)
            .err()
            .unwrap()
            .to_string(),
        INVALID
    );

    let malformed_candidate_path = tempdir.path().join("malformed-candidate.sqlite3");
    drop(
        Store::open_or_create(
            &malformed_candidate_path,
            faucet_account_id(),
            trusted_anchor,
        )
        .unwrap(),
    );
    let connection = rusqlite::Connection::open(&malformed_candidate_path).unwrap();
    connection
        .execute(
            "INSERT INTO burns (note_id, nullifier, note, creation_block)
             VALUES (X'00', X'01', X'02', 0)",
            [],
        )
        .unwrap();
    drop(connection);
    assert_eq!(
        Store::open_or_create(
            &malformed_candidate_path,
            faucet_account_id(),
            trusted_anchor,
        )
        .err()
        .unwrap()
        .to_string(),
        INVALID
    );

    // A note cannot be saved with a block that comes before the one it was created in.
    let later_note_path = tempdir.path().join("later-note.sqlite3");
    let mut store =
        Store::open_or_create(&later_note_path, faucet_account_id(), trusted_anchor).unwrap();
    assert_eq!(
        store
            .save_scan_progress(
                &[BurnCandidate::new(
                    candidate.note().clone(),
                    BlockNumber::from(3u32),
                    faucet_account_id(),
                )
                .unwrap()],
                &[],
                &BlockHeader::mock(2u32, None, None, &[]),
            )
            .unwrap_err()
            .to_string(),
        CONFLICT
    );
}

#[tokio::test]
async fn discovery_applies_the_new_quorum_only_after_the_transition() {
    fn with_one_signature(block: SignedBlock) -> SignedBlock {
        let (header, body, signatures) = block.into_parts();
        let one_signature = BlockSignatures::new(signatures.as_signatures()[..1].to_vec()).unwrap();
        SignedBlock::new_unchecked(header, body, one_signature)
    }

    let mut factory = BlockFactory::with_validator_count(2);
    let anchor = factory.push(Vec::new(), Vec::new());
    factory.set_quorum(1);
    let burn = note(BurnNote::script(), NoteType::Public, 1, 41);
    let transition = factory.push(vec![burn.output], Vec::new());
    let successor = with_one_signature(factory.push(
        Vec::new(),
        vec![transaction(faucet_account_id(), &[burn.nullifier])],
    ));

    // One validator cannot authorize the reduction from two signatures to one.
    let tempdir = tempfile::tempdir().unwrap();
    let (mut attester, _) = start(
        &tempdir,
        vec![anchor.clone(), with_one_signature(transition.clone())],
        scan_limits(1, 1),
    )
    .await;
    assert!(matches!(
        attester.discover_burns().await,
        Err(DiscoverError::ChainDiverged)
    ));
    assert_eq!(&saved_checkpoint(&attester.store), anchor.header());
    assert!(attester.store.candidates().unwrap().is_empty());
    drop(attester);

    // Both validators signed the same transition. Its successor needs only one.
    let (mut attester, _) = start(
        &tempdir,
        vec![anchor, transition, successor.clone()],
        scan_limits(2, 2),
    )
    .await;
    attester.discover_burns().await.unwrap();
    assert_eq!(&saved_checkpoint(&attester.store), successor.header());
    let burns = attester.store.discovered_burns().unwrap();
    assert_eq!(burns.len(), 1);
    assert_eq!(burns[0].note_id(), burn.id);
}

/// Rejects missing, skipped, body-inconsistent, badly signed, and regressed chains. A bad block
/// never advances the checkpoint, while earlier verified blocks remain saved for the next attempt.
#[tokio::test]
async fn bad_blocks_are_rejected() {
    enum Expected {
        ReadFailure,
        Divergence,
    }

    let mut configured_factory = BlockFactory::new();
    let configured_anchor = configured_factory.push(Vec::new(), Vec::new());
    let mut served_factory = BlockFactory::new();
    let served_anchor = served_factory.push(Vec::new(), Vec::new());
    let tempdir = tempfile::tempdir().unwrap();
    let config = test_config(&tempdir, &configured_anchor, 1);
    let (chain, _) = TestChain::new(vec![served_anchor], scan_limits(1, 0));
    assert!(start_attester(config, chain, ready_circle()).await.is_err());

    let (header, _, signatures) = configured_anchor.clone().into_parts();
    let injected = note(BurnNote::script(), NoteType::Public, 1, 29);
    let tampered_body = BlockBody::new_unchecked(
        Vec::new(),
        vec![vec![(0, injected.output)]],
        Vec::new(),
        OrderedTransactionHeaders::new_unchecked(Vec::new()),
    );
    let tampered_anchor = SignedBlock::new_unchecked(header, tampered_body, signatures);
    let tempdir = tempfile::tempdir().unwrap();
    let config = test_config(&tempdir, &configured_anchor, 1);
    let (chain, _) = TestChain::new(vec![tampered_anchor], scan_limits(1, 0));
    assert!(start_attester(config, chain, ready_circle()).await.is_err());

    let cases = [
        ("missing", 0u8, Expected::ReadFailure),
        ("skipped", 1u8, Expected::Divergence),
        ("bad body", 2u8, Expected::Divergence),
        ("bad signature", 3u8, Expected::Divergence),
    ];
    for (name, mutation, expected) in cases {
        let mut factory = BlockFactory::new();
        factory.push(Vec::new(), Vec::new());
        factory.push(Vec::new(), Vec::new());
        factory.push(Vec::new(), Vec::new());
        let mut blocks = factory.blocks();
        let mut missing = false;
        match mutation {
            0 => missing = true,
            1 => blocks[1] = blocks[2].clone(),
            2 => {
                let (header, _, signatures) = blocks[1].clone().into_parts();
                let injected = note(BurnNote::script(), NoteType::Public, 1, 30);
                let body = BlockBody::new_unchecked(
                    Vec::new(),
                    vec![vec![(0, injected.output)]],
                    Vec::new(),
                    OrderedTransactionHeaders::new_unchecked(Vec::new()),
                );
                blocks[1] = SignedBlock::new_unchecked(header, body, signatures);
            }
            3 => {
                let (header, body, _) = blocks[1].clone().into_parts();
                blocks[1] = SignedBlock::new_unchecked(
                    header,
                    body,
                    BlockSignatures::new(Vec::new()).unwrap(),
                );
            }
            _ => unreachable!(),
        }

        let tempdir = tempfile::tempdir().unwrap();
        let anchor = blocks[0].clone();
        let config = test_config(&tempdir, &anchor, 1);
        let (chain, _) = TestChain::new(blocks, scan_limits(3, 2));
        let chain = if missing { chain.missing_at(1) } else { chain };
        let mut attester = start_attester(config, chain, ready_circle()).await.unwrap();
        let error = attester
            .discover_burns()
            .await
            .expect_err("invalid chain must fail");
        match expected {
            Expected::ReadFailure => assert!(matches!(error, DiscoverError::Chain(_)), "{name}"),
            Expected::Divergence => {
                assert!(matches!(error, DiscoverError::ChainDiverged), "{name}")
            }
        }
        // The anchor stays the checkpoint.
        assert_eq!(
            &saved_checkpoint(&attester.store),
            anchor.header(),
            "{name}"
        );
        assert!(attester.store.candidates().unwrap().is_empty(), "{name}");
        assert!(
            attester.store.discovered_burns().unwrap().is_empty(),
            "{name}"
        );
    }

    let mut factory = BlockFactory::new();
    factory.push(Vec::new(), Vec::new());
    let saved_note = note(BurnNote::script(), NoteType::Public, 1, 31);
    let saved_block = factory.push(vec![saved_note.output.clone()], Vec::new());
    factory.push(Vec::new(), Vec::new());
    let mut blocks = factory.blocks();
    let (header, body, _) = blocks[2].clone().into_parts();
    blocks[2] = SignedBlock::new_unchecked(header, body, BlockSignatures::new(Vec::new()).unwrap());
    let tempdir = tempfile::tempdir().unwrap();
    let (mut attester, _) = start(&tempdir, blocks, scan_limits(3, 2)).await;
    assert!(matches!(
        attester.discover_burns().await,
        Err(DiscoverError::ChainDiverged)
    ));
    assert_eq!(
        saved_checkpoint(&attester.store),
        saved_block.header().clone()
    );
    assert_eq!(
        attester.store.candidates().unwrap()[0].note(),
        &saved_note.public_note.unwrap()
    );

    // Reporting block 12 is not evidence of ten descendants after the burn in block 2.
    for bad_signature in [false, true] {
        let mut factory = BlockFactory::new();
        factory.push(Vec::new(), Vec::new());
        let burn = note(BurnNote::script(), NoteType::Public, 1, 32);
        factory.push(vec![burn.output], Vec::new());
        let consumed = factory.push(
            Vec::new(),
            vec![transaction(faucet_account_id(), &[burn.nullifier])],
        );
        let mut blocks = factory.blocks();
        if bad_signature {
            let (header, body, _) = factory.push(Vec::new(), Vec::new()).into_parts();
            blocks.push(SignedBlock::new_unchecked(
                header,
                body,
                BlockSignatures::new(Vec::new()).unwrap(),
            ));
        }
        let tempdir = tempfile::tempdir().unwrap();
        let config = test_config(&tempdir, &blocks[0], 10);
        let (chain, _) = TestChain::new(blocks, scan_limits(12, 12));
        let mut attester = start_attester(config, chain, ready_circle()).await.unwrap();
        let error = attester
            .discover_burns()
            .await
            .expect_err("descendant must authenticate");
        if bad_signature {
            assert!(matches!(error, DiscoverError::ChainDiverged));
        } else {
            assert!(matches!(error, DiscoverError::Chain(_)));
        }
        assert_eq!(saved_checkpoint(&attester.store), consumed.header().clone());
        assert_eq!(
            attester.store.discovered_burns().unwrap()[0].note_id(),
            burn.id
        );
        assert!(attester
            .store
            .burns_ready_for_withdrawal(12u32.into(), 10)
            .unwrap()
            .is_empty());
    }

    let mut factory = BlockFactory::new();
    factory.push(Vec::new(), Vec::new());
    factory.push(Vec::new(), Vec::new());
    factory.push(Vec::new(), Vec::new());
    let mut fork_factory = factory.clone();
    factory.push(Vec::new(), Vec::new());
    factory.push(Vec::new(), Vec::new());
    let fork_note = note(BurnNote::script(), NoteType::Public, 1, 32);
    fork_factory.push(vec![fork_note.output], Vec::new());
    fork_factory.push(Vec::new(), Vec::new());
    let tempdir = tempfile::tempdir().unwrap();
    let (mut attester, controls) = start(&tempdir, factory.blocks(), scan_limits(0, 0)).await;
    let request_count = controls.requests.lock().unwrap().len();
    // With no block past the anchor, discovery only compares that checkpoint with the node.
    attester.discover_burns().await.unwrap();
    assert_eq!(
        controls.requests.lock().unwrap()[request_count..],
        [BlockNumber::GENESIS]
    );
    assert_eq!(
        saved_checkpoint(&attester.store),
        factory.blocks()[0].header().clone()
    );

    let tempdir = tempfile::tempdir().unwrap();
    let (mut attester, controls) = start(&tempdir, factory.blocks(), scan_limits(3, 3)).await;
    attester.discover_burns().await.unwrap();
    controls.requests.lock().unwrap().clear();
    *controls.scan_limits.lock().unwrap() = scan_limits(3, 0);
    attester.discover_burns().await.unwrap();
    assert_eq!(
        *controls.requests.lock().unwrap(),
        [BlockNumber::from(3u32)]
    );
    assert_eq!(
        saved_checkpoint(&attester.store).block_num(),
        BlockNumber::from(3u32)
    );

    let saved_state = saved_checkpoint(&attester.store);
    drop(attester);
    let blocks = factory.blocks();
    let config = test_config(&tempdir, &blocks[0], 1);
    let (chain, _) = TestChain::new(fork_factory.blocks(), scan_limits(3, 0));
    let error = Attester::start(
        config,
        Box::new(chain),
        ready_circle(),
        development_pair().await,
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(
        error.downcast_ref::<DiscoverError>(),
        Some(DiscoverError::ChainDiverged)
    ));

    let config = test_config(&tempdir, &blocks[0], 1);
    let (chain, _) = TestChain::new(blocks.clone(), scan_limits(3, 0));
    let error = Attester::start(
        config,
        Box::new(chain.missing_at(3)),
        ready_circle(),
        development_pair().await,
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(
        error.downcast_ref::<DiscoverError>(),
        Some(DiscoverError::Chain(_))
    ));

    let config = test_config(&tempdir, &blocks[0], 1);
    let (chain, _) = TestChain::new(blocks, scan_limits(3, 0));
    let attester = Attester::start(
        config,
        Box::new(chain),
        ready_circle(),
        development_pair().await,
    )
    .await
    .unwrap();
    assert_eq!(saved_checkpoint(&attester.store), saved_state);
    assert!(attester.store.candidates().unwrap().is_empty());
}

/// A note published again with the same id, before or after the faucet consumed it, is the same
/// note and is skipped instead of halting discovery.
#[tokio::test]
async fn repeated_note_is_skipped() {
    let mut factory = BlockFactory::new();
    factory.push(Vec::new(), Vec::new());
    let burn = note(BurnNote::script(), NoteType::Public, 1, 40);
    factory.push(vec![burn.output.clone()], Vec::new());
    factory.push(vec![burn.output.clone()], Vec::new());
    factory.push(
        Vec::new(),
        vec![transaction(faucet_account_id(), &[burn.nullifier])],
    );
    factory.push(vec![burn.output], Vec::new());
    let tempdir = tempfile::tempdir().unwrap();
    let (mut attester, _) = start(&tempdir, factory.blocks(), scan_limits(4, 4)).await;

    attester.discover_burns().await.unwrap();

    assert_eq!(
        saved_checkpoint(&attester.store).block_num(),
        BlockNumber::from(4u32)
    );
    assert!(attester.store.candidates().unwrap().is_empty());
    assert_eq!(
        attester
            .store
            .discovered_burns()
            .unwrap()
            .iter()
            .map(DiscoveredBurn::note_id)
            .collect::<Vec<_>>(),
        [burn.id]
    );
}

/// While the anchor is the only checkpoint, a node still short of it is not a divergence.
#[tokio::test]
async fn node_behind_the_anchor_waits_on_a_fresh_store() {
    let mut factory = BlockFactory::new();
    factory.push(Vec::new(), Vec::new());
    factory.push(Vec::new(), Vec::new());
    let anchor = factory.push(Vec::new(), Vec::new());
    let tempdir = tempfile::tempdir().unwrap();
    let config = test_config(&tempdir, &anchor, 1);
    let (chain, controls) = TestChain::new(factory.blocks(), scan_limits(1, 1));
    let mut attester = Attester::start(
        config,
        Box::new(chain),
        ready_circle(),
        development_pair().await,
    )
    .await
    .unwrap();

    attester.discover_burns().await.unwrap();

    assert_eq!(
        *controls.requests.lock().unwrap(),
        [BlockNumber::from(2u32)]
    );
    assert_eq!(&saved_checkpoint(&attester.store), anchor.header());
}

/// A token cancelled before the first cycle returns before any stage runs or any sleep starts.
#[tokio::test]
async fn run_stops_when_shutdown_is_set() {
    let mut factory = BlockFactory::new();
    factory.push(Vec::new(), Vec::new());
    let tempdir = tempfile::tempdir().unwrap();
    let (mut attester, controls) = start(&tempdir, factory.blocks(), scan_limits(0, 0)).await;

    let shutdown = CancellationToken::new();
    shutdown.cancel();
    attester.run(shutdown).await.unwrap();

    assert_eq!(*controls.scan_limit_requests.lock().unwrap(), 0);
    assert_eq!(*controls.requests.lock().unwrap(), [BlockNumber::GENESIS]);
}

/// A cycle's span is marked failed from the discovery error alone, so the alerts depend on these
/// classes and names.
#[test]
fn discovery_errors_classify_as_their_cycle_failures() {
    use usdcx_telemetry::Classified as _;
    use usdcx_telemetry::FailureClass::{Actionable, Integrity, Transient};

    use crate::chain::ChainError;

    for (error, failure) in [
        (
            DiscoverError::Chain(ChainError::Unavailable),
            Transient("chain_read"),
        ),
        (DiscoverError::ChainDiverged, Integrity("chain_diverged")),
        (
            DiscoverError::Store(anyhow::anyhow!("disk full")),
            Actionable("store"),
        ),
    ] {
        assert_eq!(error.failure(), failure, "{error:?}");
    }
}
