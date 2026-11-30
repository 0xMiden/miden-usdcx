//! Miden transaction submission for mint-note pages.
//!
//! [`MidenClient`] is the surface the relay loop needs; [`NodeClient`] implements it against a
//! Miden node. Submitting is only half the job: the node accepts a transaction into its mempool
//! long before it lands in a block, so every submission here is followed by a wait for inclusion.
//! Until that wait succeeds the page is not done, and the scan's progress does not move past it.
//!
//! Every mint transaction is given an expiration block, so the wait always has an answer. A
//! transaction the chain has reached the expiration block of can no longer be included by anyone:
//! the wait ends in failure on a fact about the chain rather than on a guess about how long is too
//! long, and the page is retried. The client's own limit on how long a transaction may stay pending
//! is such a guess, so it is turned off.
//!
//! One page is one transaction. That is what makes the retry above clean: a page either lands
//! whole or lands not at all, so a retry never re-mints a deposit an earlier attempt already got on
//! chain. An operator who wants smaller proofs turns the page size down, which shrinks the
//! transaction and the retry unit together.
//!
//! Before a page is submitted, the faucet's used-nonce map is read for the deposits on it, so a
//! deposit the faucet has already minted is dropped before any proof is built for it. That is what
//! keeps replaying the feed cheap after the state file is lost: the replay costs reads, not proofs.
//! The client watches the faucet alongside the relayer's own account, so those reads are answered
//! from the local store, as of the client's last sync. The same read follows the deposits of
//! earlier pages until the faucet mints them.
//!
//! A failed node request, or a transaction that expired or was discarded, is `transient`: the page is
//! retried on the next scan. While a submitted transaction is being waited for, a failed sync is
//! first tried again a few times, since giving up on a transaction that may still land has the
//! page submitted a second time. A failure of the client's own store, or a transaction request the client
//! will not build, is `actionable`, since retrying the page meets it again.

use std::fmt;
use std::fs;
use std::future::Future;
use std::num::NonZeroU16;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, ensure, Context, Result};
use miden_client::builder::ClientBuilder;
use miden_client::keystore::FilesystemKeyStore;
use miden_client::rpc::{
    AddTransactionError, Endpoint, EndpointError, GrpcClient, GrpcError, RpcEndpoint, RpcError,
};
use miden_client::store::{SettingScope, Store, TransactionFilter};
use miden_client::transaction::{TransactionRequestBuilder, TransactionStatus};
use miden_client::{Client, ClientError};
use miden_client_sqlite_store::SqliteStore;
use miden_protocol::account::AccountId;
use miden_protocol::block::BlockNumber;
use miden_protocol::note::Note;
use miden_protocol::transaction::TransactionId;
use miden_protocol::{EMPTY_WORD, MAX_OUTPUT_NOTES_PER_TX};
use tracing::field::{display, Empty};
use tracing::{instrument, warn, Span};
use usdcx_telemetry::FailureClass::{Actionable, Transient};
use usdcx_telemetry::{Classify, Failure, FailureClass, FailureContext as _};

use miden_usdcx::account::XReserveFaucetExtension;
use miden_usdcx::xreserve::encoding::DepositNonce;

use crate::circle::PageSize;
use crate::config::Config;
use crate::prover::RemoteProver;

/// How long one node RPC call may take. The calls are a state sync and a transaction submission
/// against a node the relayer operator runs, so this is a liveness bound, not a tuning knob.
const RPC_TIMEOUT: Duration = Duration::from_secs(30);

/// How long to wait between asking the node whether a submitted transaction made it into a block.
/// Blocks are produced far more slowly than this, so a shorter interval only adds traffic.
const INCLUSION_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// How many syncs in a row may fail while waiting for a transaction before the wait gives up. One
/// dropped request should not abandon a transaction the node may still include, while a node that
/// stays unreachable has to end the wait, so the scan fails where an operator can see it.
const FAILED_SYNCS_BEFORE_GIVING_UP: u32 = 3;

/// The file the Miden client keeps its store in, inside the configured data directory.
const STORE_FILE: &str = "store.sqlite3";

/// The directory the relayer account's signing key is read from, inside the configured data
/// directory.
const KEYSTORE_DIR: &str = "keystore";

/// Circle's allowed page range must stay below the protocol's output-note ceiling. The relayer
/// caps actual requests further for its proving mode.
const _: () = assert!(PageSize::MAX as usize <= MAX_OUTPUT_NOTES_PER_TX);

/// Checks which deposits the faucet has already minted, then submits a page of mint notes to
/// Miden and waits for them to be included on chain.
///
/// This is the surface the relay loop needs from a Miden client. It is a trait so that the loop
/// can be exercised without a node. Its futures are not required to be `Send`, because the Miden
/// client's own futures are not.
pub trait MidenClient {
    /// Keeps the deposit nonces the faucet has not minted yet, in their original order.
    ///
    /// Dropping a deposit is final: the faucet only ever adds to its used-nonce map. Keeping one is
    /// not, because a mint note already on chain for the same deposit may be consumed before the
    /// new one; the faucet refuses the second of the two, so that costs a proof and nothing more.
    fn retain_unminted(
        &mut self,
        nonces: Vec<DepositNonce>,
    ) -> impl Future<Output = Result<Vec<DepositNonce>, Failure>>;

    /// Submits `notes` as ONE transaction of the relayer's account and returns its identifier,
    /// already included in a block.
    ///
    /// The caller counts the page as handled after this method succeeds. Returning before
    /// inclusion could move the watermark past deposits whose transaction is later dropped.
    fn submit_notes(
        &mut self,
        notes: Vec<Note>,
    ) -> impl Future<Output = Result<TransactionId, Failure>>;
}

/// How many blocks past the one it was built against a mint transaction may still be included in.
///
/// This is what makes "it will never land" an observable fact rather than an assumption: once the
/// chain is past a transaction's expiration block, no block can carry it any more. Too small a
/// delta expires transactions that were merely slow to prove or to reach a block; too large a one
/// leaves a page waiting longer before the relayer gives up on it and retries.
///
/// The delta is non-zero by construction: zero would expire a transaction at the very block it was
/// built against, leaving it no block it could ever be included in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpirationDelta(NonZeroU16);

impl ExpirationDelta {
    /// The delta, as the number of blocks the transaction request is given.
    pub fn get(self) -> u16 {
        self.0.get()
    }
}

impl TryFrom<u16> for ExpirationDelta {
    type Error = anyhow::Error;

    fn try_from(value: u16) -> Result<Self> {
        NonZeroU16::new(value)
            .map(Self)
            .context("the expiration delta must be at least 1 block, got 0")
    }
}

impl FromStr for ExpirationDelta {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let value = value
            .parse::<u16>()
            .context("the expiration delta is not a number of blocks")?;
        Self::try_from(value)
    }
}

impl fmt::Display for ExpirationDelta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// A Miden client pointed at a node, with the relayer's account tracked and its signing key to
/// hand, and the faucet watched so its storage can be read locally.
pub struct NodeClient {
    client: Client<FilesystemKeyStore>,
    /// The relayer's account, which the client tracks and whose key signs the mint transactions.
    relayer: AccountId,
    /// The faucet the client was told to watch at startup, and so the only one whose storage it
    /// can read.
    faucet: AccountId,
    expiration_delta: ExpirationDelta,
}

impl NodeClient {
    /// Connects to the configured node, opens the local store and keystore, starts tracking the
    /// relayer's account and starts watching the faucet.
    ///
    /// The relayer account must already exist on chain and its signing key must already be in the
    /// keystore directory; this only teaches the local client about the account. It checks node
    /// access and account availability, not possession of the signing key or future transaction
    /// success.
    ///
    /// The configured attester public key must be one the faucet has enabled. This is a check of
    /// the configuration, not of any signature: it does not show that the key signed the
    /// attestations Circle serves, and a key the faucet disables later is noticed only at the next
    /// start.
    ///
    /// Watching the faucet on a fresh store downloads its whole used-nonce map, which holds one
    /// entry per deposit ever minted, so the first start against a long-lived faucet is slow. A
    /// store carried over from an earlier run already has it and only syncs what changed since.
    ///
    /// # Errors
    ///
    /// - The node URL is not an endpoint, or the node cannot be reached.
    /// - The data directory, its store, or its keystore cannot be opened.
    /// - The node does not know the relayer account or the faucet.
    /// - The faucet has not enabled the configured attester public key.
    pub async fn new(config: &Config) -> Result<Self> {
        config.validate_prover()?;
        let endpoint = Endpoint::try_from(config.miden_node_url.as_str())
            .map_err(|error| anyhow!("the miden node url is not an endpoint: {error}"))?;

        let data_dir = &config.miden_data_dir;
        fs::create_dir_all(data_dir).with_context(|| {
            format!("creating the miden data directory `{}`", data_dir.display())
        })?;
        let keystore = FilesystemKeyStore::new(data_dir.join(KEYSTORE_DIR))
            .map_err(|error| anyhow!("opening the miden keystore: {error}"))?;
        let store = open_client_store(data_dir.join(STORE_FILE))
            .await
            .context("opening the Miden client store")?;

        let mut builder = ClientBuilder::new()
            .rpc(Arc::new(GrpcClient::new(
                &endpoint,
                RPC_TIMEOUT.as_millis() as u64,
            )))
            .store(Arc::new(store))
            .authenticator(Arc::new(keystore))
            // By default the client gives up on a pending transaction 20 blocks after it was
            // submitted and reports it discarded. That is the client's guess: the chain can still
            // include the transaction until its expiration block, and the wait for inclusion must
            // end on what the chain did.
            .tx_discard_delta(None);
        if let Some(url) = &config.prover_url {
            builder = builder.prover(Arc::new(RemoteProver::new(url, config.prover_timeout)));
        }
        let mut client = builder.build().await.context("building the miden client")?;

        client
            .sync_state()
            .await
            .context("the first sync with the miden node")?;

        // A store carried over from an earlier run already tracks the account; a fresh one has to
        // be told about it, which fails loudly if the node has never seen it.
        let relayer = config.relayer_account_id;
        if client.get_account(relayer).await?.is_none() {
            client
                .import_account_by_id(relayer)
                .await
                .with_context(|| format!("the node does not know the relayer account {relayer}"))?;
        }

        // Watched rather than imported: the client keeps the faucet's storage current on every
        // sync but does not pull the notes addressed to it, which are every mint note on chain.
        let faucet = config.faucet_account_id;
        if client.get_account(faucet).await?.is_none() {
            client
                .import_watched_account_by_id(faucet)
                .await
                .with_context(|| format!("watching the faucet {faucet}"))?;
        }

        // The faucet refuses every mint note presenting a key it has not enabled, and the relayer
        // would never see those refusals: its own transactions keep landing. So a key the faucet
        // does not list is caught here, before any deposit is relayed. The faucet stores an empty
        // word for a key it has disabled, which reads the same as one it never listed.
        let attester = client
            .account_reader(faucet)
            .get_storage_map_item(
                XReserveFaucetExtension::xreserve_attesters_slot().clone(),
                config.attester_public_key.to_storage_map_key(),
            )
            .await
            .with_context(|| format!("reading the attesters of the faucet {faucet}"))?;
        ensure!(
            attester != EMPTY_WORD,
            "the attester public key is not enabled on the faucet {faucet}"
        );

        Ok(Self {
            client,
            relayer,
            faucet,
            expiration_delta: config.expiration_delta,
        })
    }
}

async fn open_client_store(path: PathBuf) -> Result<SqliteStore> {
    let store = SqliteStore::new(path).await?;
    let limits = store
        .get_setting(SettingScope::Client, "rpc_limits".into())
        .await?;
    // SDK v0.17 cached four u32 limits. The v0.18 client expects five and fetches them on sync.
    if limits.is_some_and(|bytes| bytes.len() == 16) {
        store
            .remove_setting(SettingScope::Client, "rpc_limits".into())
            .await?;
    }
    Ok(store)
}

impl MidenClient for NodeClient {
    /// Syncs, then reads each nonce's entry in the faucet's used-nonce map from the local store.
    ///
    /// The sync is what keeps the answer current: a relayer that has been caught up for a while
    /// has not synced since its last transaction, and the faucet has minted since. The reads
    /// themselves never reach the node.
    #[instrument(name = "relayer.retain_unminted", skip_all, fields(nonces.count = nonces.len(), unminted.count = Empty))]
    async fn retain_unminted(
        &mut self,
        nonces: Vec<DepositNonce>,
    ) -> Result<Vec<DepositNonce>, Failure> {
        // Nothing to check is not worth a sync.
        if nonces.is_empty() {
            return Ok(nonces);
        }

        self.client
            .sync_state()
            .await
            .classify_with(|error| client_class(error, "node_sync"))
            .context("syncing before reading the used nonces")?;

        let slot = XReserveFaucetExtension::used_nonces_slot();
        let faucet = self.faucet;
        let faucet_storage = self.client.account_reader(faucet);
        let mut unminted = Vec::with_capacity(nonces.len());
        for nonce in nonces {
            let value = faucet_storage
                .get_storage_map_item(slot.clone(), nonce.to_storage_map_key())
                .await
                .with_context(|| format!("reading the used nonces of the faucet {faucet}"))
                .classify(Actionable("client_store"))?;
            if value == EMPTY_WORD {
                unminted.push(nonce);
            }
        }

        Span::current().record("unminted.count", unminted.len());
        Ok(unminted)
    }

    /// Submits the whole page as one transaction and returns once the node has included it.
    ///
    /// The notes are the transaction's own output notes: the relayer's account creates them, and
    /// the faucet consumes them afterwards on its own.
    #[instrument(
        name = "relayer.transaction",
        skip_all,
        fields(
            notes.count = notes.len(),
            transaction.id = Empty,
            expiration_block = Empty,
            block.number = Empty,
        ),
    )]
    async fn submit_notes(&mut self, notes: Vec<Note>) -> Result<TransactionId, Failure> {
        let span = Span::current();
        let request = TransactionRequestBuilder::new()
            .own_output_notes(notes)
            .expiration_delta(self.expiration_delta.get())
            .build()
            .context("building the mint transaction")
            .classify(Actionable("transaction_request"))?;

        let sender = self.relayer;
        let client = &mut self.client;

        // The transaction executes against the account's committed state, so that state has to be
        // current before it is built.
        client
            .sync_state()
            .await
            .classify_with(|error| client_class(error, "node_sync"))
            .context("syncing before the mint transaction")?;

        let transaction = client
            .submit_new_transaction(sender, request)
            .await
            .classify_with(|error| client_class(error, "transaction_submit"))
            .context("submitting the mint transaction")?;
        span.record("transaction.id", display(transaction));

        let mut failed_syncs = 0;
        loop {
            // Only a sync moves a submitted transaction out of `Pending`: it is how the node reports
            // which transactions reached a block.
            let synced = client
                .sync_state()
                .await
                .classify_with(|error| client_class(error, "node_sync"))
                .context("syncing while waiting for the mint transaction");
            if let Err(failure) = synced {
                failed_syncs += 1;
                if !retry_sync(&failure, failed_syncs) {
                    return Err(failure);
                }
                // A failed sync says nothing about the transaction, which the node may still
                // include. Giving up here would have the page proven and submitted again beside it.
                warn!(
                    error = %format_args!("{:#}", failure.error),
                    failed_syncs,
                    "the sync failed while waiting for the mint transaction; trying again"
                );
                tokio::time::sleep(INCLUSION_POLL_INTERVAL).await;
                continue;
            }
            failed_syncs = 0;

            let record = client
                .get_transactions(TransactionFilter::Ids(vec![transaction]))
                .await
                .context("reading the mint transaction's status")
                .and_then(|mut records| {
                    records.pop().with_context(|| {
                        format!("the client stopped tracking the transaction {transaction}")
                    })
                })
                .classify(Actionable("client_store"))?;
            let expiration_block = record.details.expiration_block_num;
            span.record("expiration_block", expiration_block.as_u32());

            // The chain tip as this client last saw it, which the sync above just refreshed.
            let chain_tip = client
                .get_sync_height()
                .await
                .context("reading how far the chain has been synced")
                .classify(Actionable("client_store"))?;

            match inclusion(&record.status, chain_tip, expiration_block).map_err(|failure| {
                Failure {
                    error: failure
                        .error
                        .context(format!("the mint transaction {transaction} never landed")),
                    ..failure
                }
            })? {
                Inclusion::Included(block) => {
                    span.record("block.number", block.as_u32());
                    return Ok(transaction);
                }
                Inclusion::Waiting => tokio::time::sleep(INCLUSION_POLL_INTERVAL).await,
            }
        }
    }
}

/// The class of a Miden client error under `kind`.
///
/// Node RPC failures are `transient`. Other errors come from the client's own store, its keystore,
/// or executing and proving the transaction, such as a signing key missing from the keystore, and
/// retrying will not fix those, so they are `actionable`.
fn client_class(error: &ClientError, kind: &'static str) -> FailureClass {
    match error {
        ClientError::RpcError(_) => Transient(kind),
        _ => Actionable(kind),
    }
}

/// Recognizes the node's explicit expiration rejection, not a timeout.
pub(crate) fn is_expired_submission(error: &anyhow::Error) -> bool {
    matches!(
        error.downcast_ref::<ClientError>(),
        Some(ClientError::RpcError(RpcError::RequestError {
            endpoint: RpcEndpoint::SubmitProvenTx,
            error_kind: GrpcError::InvalidArgument,
            endpoint_error: Some(EndpointError::AddTransaction(AddTransactionError::Expired)),
            ..
        }))
    )
}

/// Whether the wait for a transaction tries again after a sync failed, given how many have failed
/// in a row, this one included.
///
/// Only a failed exchange with the node is worth another try, and only so many times in a row:
/// past that the node is treated as unreachable and the wait ends with the failure.
fn retry_sync(failure: &Failure, failed_syncs: u32) -> bool {
    matches!(failure.class, Transient(_)) && failed_syncs < FAILED_SYNCS_BEFORE_GIVING_UP
}

/// What a submitted transaction's latest status means to the caller waiting on it.
#[derive(Debug, PartialEq, Eq)]
enum Inclusion {
    /// The transaction is in this block.
    Included(BlockNumber),
    /// Not yet, and there is still time.
    Waiting,
}

/// Reads a submitted transaction's status against the chain it is waiting on.
///
/// A discarded transaction can never commit, so it ends the wait as an error rather than something
/// to keep polling. The client is built to discard only on what the chain did: the transaction
/// expired, or the account moved on without it. A chain that has reached the transaction's expiration block ends it the same
/// way, and for the same reason: no later block can carry the transaction, so waiting on it would
/// never end. Either way the relay loop retries the page from the cursor, so both are `transient`.
///
/// The tip reaching the expiration block is already decisive. The tip is a height the client has
/// synced, so by the time it reads the expiration block the transaction would have been reported as
/// committed if that block carried it.
fn inclusion(
    status: &TransactionStatus,
    chain_tip: BlockNumber,
    expiration_block: BlockNumber,
) -> Result<Inclusion, Failure> {
    match status {
        TransactionStatus::Committed { block_number, .. } => Ok(Inclusion::Included(*block_number)),
        TransactionStatus::Discarded(cause) => Err(Failure::new(
            Transient("transaction_discarded"),
            anyhow!("the node discarded it: {cause}"),
        )),
        TransactionStatus::Pending if chain_tip >= expiration_block => Err(Failure::new(
            Transient("transaction_expired"),
            anyhow!(
                "it expired at block {} and the chain is at {}",
                expiration_block.as_u32(),
                chain_tip.as_u32()
            ),
        )),
        TransactionStatus::Pending => Ok(Inclusion::Waiting),
    }
}

#[cfg(test)]
mod tests {
    use miden_client::transaction::DiscardCause;
    use rstest::rstest;

    use super::*;

    /// The block the transactions under test expire at.
    const EXPIRATION_BLOCK: u32 = 100;

    #[tokio::test]
    async fn reopening_a_v017_store_discards_only_the_old_rpc_limits() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join(STORE_FILE);
        let store = SqliteStore::new(path.clone()).await?;
        let legacy = [100_u32, 1000, 1000, 1000].map(u32::to_le_bytes).concat();
        store
            .set_setting(SettingScope::Client, "rpc_limits".into(), legacy)
            .await?;
        store
            .set_setting(SettingScope::User, "rpc_limits".into(), vec![1])
            .await?;
        drop(store);

        let store = open_client_store(path.clone()).await?;
        assert_eq!(store.get_rpc_limits().await?, None);
        assert_eq!(
            store
                .get_setting(SettingScope::User, "rpc_limits".into())
                .await?,
            Some(vec![1])
        );
        let current = miden_client::rpc::RpcLimits::default();
        store.set_rpc_limits(current).await?;
        drop(store);

        assert_eq!(
            open_client_store(path).await?.get_rpc_limits().await?,
            Some(current)
        );
        Ok(())
    }

    /// A committed status reporting this block.
    fn committed(block: u32) -> TransactionStatus {
        TransactionStatus::Committed {
            block_number: BlockNumber::from(block),
            commit_timestamp: 0,
        }
    }

    /// Reads a status against a chain whose tip is at this block.
    fn inclusion_at(status: &TransactionStatus, chain_tip: u32) -> Result<Inclusion, Failure> {
        inclusion(
            status,
            BlockNumber::from(chain_tip),
            BlockNumber::from(EXPIRATION_BLOCK),
        )
    }

    /// A transaction in a block is included, even once the chain is past its expiration block —
    /// expiry only ever bounds where it could land, never unlands it.
    #[rstest]
    #[case::before_expiry(EXPIRATION_BLOCK - 1)]
    #[case::past_expiry(EXPIRATION_BLOCK + 1)]
    fn a_committed_transaction_is_included(#[case] chain_tip: u32) {
        assert_eq!(
            inclusion_at(&committed(7), chain_tip).unwrap(),
            Inclusion::Included(BlockNumber::from(7))
        );
    }

    /// A pending transaction is waited for while a block that could still carry it is to come.
    #[test]
    fn a_pending_transaction_is_waited_for() {
        assert_eq!(
            inclusion_at(&TransactionStatus::Pending, EXPIRATION_BLOCK - 1).unwrap(),
            Inclusion::Waiting
        );
    }

    /// Once the chain has synced the expiration block without the transaction in it, no block can
    /// carry it any more, so the wait ends rather than running forever.
    #[rstest]
    #[case::at_expiry(EXPIRATION_BLOCK)]
    #[case::past_expiry(EXPIRATION_BLOCK + 1)]
    fn a_pending_transaction_the_chain_has_reached_the_expiry_of_is_an_error(
        #[case] chain_tip: u32,
    ) {
        let failure = inclusion_at(&TransactionStatus::Pending, chain_tip).unwrap_err();
        assert!(
            failure.to_string().contains("expired at block 100"),
            "unexpected error: {failure}"
        );
        assert_eq!(failure.class, Transient("transaction_expired"));
    }

    /// A discarded transaction can never commit, so waiting on it would never end.
    #[test]
    fn a_discarded_transaction_is_an_error() {
        let failure = inclusion_at(
            &TransactionStatus::Discarded(DiscardCause::Expired),
            EXPIRATION_BLOCK - 1,
        )
        .unwrap_err();
        assert!(
            failure.to_string().contains("discarded"),
            "unexpected error: {failure}"
        );
        assert_eq!(failure.class, Transient("transaction_discarded"));
    }

    /// Only a failed exchange with the node is retried by design; a client error of its own needs
    /// an operator.
    #[rstest]
    #[case::node(
        ClientError::RpcError(RpcError::ExpectedDataMissing("block header".into())),
        Transient("node_sync")
    )]
    #[case::client(ClientError::AccountNonceTooLow, Actionable("node_sync"))]
    #[case::local_prover(
        miden_client::transaction::TransactionProverError::other("local proof failed").into(),
        Actionable("node_sync")
    )]
    fn client_errors_are_transient_only_from_the_node(
        #[case] error: ClientError,
        #[case] class: FailureClass,
    ) {
        assert_eq!(client_class(&error, "node_sync"), class);
    }

    #[test]
    fn only_an_explicit_submission_expiration_reduces_batches() {
        use AddTransactionError::{CapacityExceeded, Expired};
        use GrpcError::{DeadlineExceeded, InvalidArgument, Unavailable};
        use RpcEndpoint::{GetAccount, SubmitProvenTx};

        for (endpoint, error_kind, rejection, expected) in [
            (SubmitProvenTx, InvalidArgument, Some(Expired), true),
            (GetAccount, InvalidArgument, Some(Expired), false),
            (SubmitProvenTx, DeadlineExceeded, Some(Expired), false),
            (SubmitProvenTx, Unavailable, None, false),
            (SubmitProvenTx, InvalidArgument, None, false),
            (
                SubmitProvenTx,
                InvalidArgument,
                Some(CapacityExceeded),
                false,
            ),
        ] {
            let error = ClientError::RpcError(RpcError::RequestError {
                endpoint,
                error_kind,
                endpoint_error: rejection.map(EndpointError::AddTransaction),
                source: None,
            });
            let failure = Failure::new(Transient("transaction_submit"), error)
                .context("submitting the mint transaction");
            assert_eq!(is_expired_submission(&failure.error), expected);
        }
        assert!(!is_expired_submission(&anyhow!("transaction expired")));
        let expired = inclusion_at(&TransactionStatus::Pending, EXPIRATION_BLOCK).unwrap_err();
        assert!(!is_expired_submission(&expired.error));
    }

    /// While waiting for a transaction, a failed exchange with the node is tried again until three
    /// have failed in a row. A failure of the client itself ends the wait at once.
    #[rstest]
    #[case::first_failure(Transient("node_sync"), 1, true)]
    #[case::second_failure(Transient("node_sync"), 2, true)]
    #[case::third_failure(Transient("node_sync"), 3, false)]
    #[case::client_failure(Actionable("node_sync"), 1, false)]
    fn a_failed_sync_is_retried_a_bounded_number_of_times(
        #[case] class: FailureClass,
        #[case] failed_syncs: u32,
        #[case] retried: bool,
    ) {
        let failure = Failure::new(class, anyhow!("the sync failed"));
        assert_eq!(retry_sync(&failure, failed_syncs), retried);
    }

    /// An expiration delta of at least one block leaves the transaction a block to land in.
    #[test]
    fn a_supported_expiration_delta_is_accepted() {
        assert_eq!(ExpirationDelta::try_from(1).unwrap().get(), 1);
    }

    /// A zero delta would expire the transaction where it was built, so it is refused.
    #[test]
    fn a_zero_expiration_delta_is_refused() {
        let error = format!("{:#}", "0".parse::<ExpirationDelta>().unwrap_err());
        assert!(
            error.contains("at least 1 block"),
            "unexpected error: {error}"
        );
    }

    /// A delta that is not a number of blocks is refused where it is parsed.
    #[test]
    fn an_expiration_delta_that_is_not_a_number_is_refused() {
        let error = format!("{:#}", "soon".parse::<ExpirationDelta>().unwrap_err());
        assert!(
            error.contains("not a number of blocks"),
            "unexpected error: {error}"
        );
    }
}
