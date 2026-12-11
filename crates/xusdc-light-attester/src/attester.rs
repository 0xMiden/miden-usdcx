//! Service startup and the sequential withdrawal-attester cycle.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use alloy_primitives::B256;
use anyhow::Context;
use miden_protocol::account::AccountId;
use miden_protocol::block::{BlockHeader, BlockNumber, SignedBlock};
use miden_protocol::note::NoteId;
use miden_protocol::transaction::OutputNote;
use miden_protocol::utils::serde::Serializable;
use miden_protocol::Word;
use reqwest::StatusCode;
use tokio_util::sync::CancellationToken;
use tracing::field::Empty;
use tracing::{error, info, info_span, instrument, warn, Instrument as _, Span};
use usdcx_telemetry::FailureClass::{Actionable, Integrity, Transient};
use usdcx_telemetry::{Classified, Classify as _, Failure, FailureClass, FailureSpanExt as _};

use crate::burn::{BurnCandidate, DiscoveredBurn};
use crate::chain::{ChainError, ChainReader};
use crate::circle::{circle_message, is_withdrawal_limit, CircleApi, CircleError};
use crate::config::Config;
use crate::signer::SignerPair;
use crate::store::{BurnHoldReason, ReleaseError, Store, TrustedAnchor, HOLDS_PAGE, INVALID};
use crate::submission::{SavedSubmission, SubmissionAttempt};

pub(crate) mod export;
use export::ExportRuntime;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DiscoverError {
    #[error("Miden chain read failed")]
    Chain(#[source] ChainError),
    /// The authenticated chain changed or its reported tip moved behind durable state. Recovery is a
    /// deliberate operator action: stop, preserve the database, independently establish the
    /// canonical chain, and assess already-submitted Circle withdrawals before re-pinning.
    #[error("Miden chain diverged from the persisted authenticated chain")]
    ChainDiverged,
    #[error("attester store failed")]
    Store(#[from] anyhow::Error),
}

/// A failed chain read is retried next cycle, a diverged chain is never trusted again, and a store
/// failure needs an operator.
impl Classified for DiscoverError {
    fn failure(&self) -> FailureClass {
        match self {
            Self::Chain(_) => Transient("chain_read"),
            Self::ChainDiverged => Integrity("chain_diverged"),
            Self::Store(_) => Actionable("store"),
        }
    }
}

pub use crate::store::Hold;
pub use crate::submission::SubmitError;
pub use crate::verify::VerifyError;

/// While Circle keeps answering 429, the pause between cycles doubles up to this limit.
const MAX_RATE_LIMITED_PAUSE: Duration = Duration::from_secs(60);

/// The most admin commands one step of a cycle handles before the cycle moves on.
///
/// The listener can keep queueing commands while they are handled, so a bound stops admin traffic
/// from holding a cycle at one step.
const ADMIN_COMMANDS_PER_CHECKPOINT: usize = 8;

#[derive(Debug)]
#[non_exhaustive]
pub struct CycleReport {
    pub discover: Result<(), DiscoverError>,
    pub submit: Result<(), SubmitError>,
}

pub struct Attester {
    pub(crate) config: Config,
    pub(crate) store: Store,
    chain: Box<dyn ChainReader>,
    pub(crate) circle: Box<dyn CircleApi>,
    signers: SignerPair,
    /// The node's latest committed block, as this cycle's discovery read it.
    node_tip: Option<BlockNumber>,
    /// Commands from the admin listener, or `None` when the listener is off or has stopped.
    ///
    /// Commands run on this task, between the cycle's store transactions, so the store has a
    /// single user and needs no lock.
    admin: Option<tokio::sync::mpsc::Receiver<crate::admin::Command>>,
    /// Once cancelled, admin commands are dropped unanswered.
    admin_shutdown: CancellationToken,
    /// Suppress unchanged identity diagnostics until the mismatch clears or the service restarts.
    pub(crate) logged_mismatches: BTreeMap<NoteId, B256>,
}

impl Attester {
    pub async fn start(
        config: Config,
        chain: Box<dyn ChainReader>,
        circle: Box<dyn CircleApi>,
        signers: SignerPair,
    ) -> anyhow::Result<Self> {
        let trusted_anchor = TrustedAnchor {
            block_num: config.trusted_anchor_block(),
            commitment: config.trusted_anchor_commitment(),
        };
        chain
            .check_connection()
            .await
            .context("failed to connect to the Miden node")?;
        if !chain
            .account_exists(&config.faucet_account_id())
            .await
            .context("failed to check the configured faucet account")?
        {
            anyhow::bail!("configured faucet account does not exist");
        }

        // Check the out-of-band pin before creating a store, so a typo cannot bind a new database
        // to the wrong anchor. `validate(None)` checks the body, not the anchor's trustworthiness.
        let block = chain
            .block_by_number(trusted_anchor.block_num)
            .await
            .context("failed to load the configured trusted anchor")?;
        if block.header().block_num() != trusted_anchor.block_num
            || block.header().commitment() != trusted_anchor.commitment
            || block.validate(None).is_err()
        {
            anyhow::bail!(
                "configured trusted anchor is not the requested, self-consistent pinned block"
            );
        }

        signers.check_expected(config.expected_signing_public_keys_hex())?;

        circle
            .check_connection()
            .await
            .context("failed to connect to the Circle API")?;

        let store = Store::open_or_create(
            config.store_path(),
            config.faucet_account_id(),
            trusted_anchor,
        )
        .context("failed to open attester store")?;
        anyhow::ensure!(
            config.withdrawal_limit().is_some() || store.first_limit_wait()?.is_none(),
            "store has withdrawals waiting for Circle's withdrawal limit; start with \
             --withdrawal-limit-message-prefix and --withdrawal-limit-retry-interval"
        );
        let checkpoint = store
            .checkpoint()
            .context("failed to load the attester's checkpoint")?;
        let mut attester = Self {
            config,
            store,
            chain,
            circle,
            signers,
            node_tip: None,
            admin: None,
            admin_shutdown: CancellationToken::new(),
            logged_mismatches: BTreeMap::new(),
        };
        match &checkpoint {
            // After a divergence, a restart must not send saved withdrawals while the node still
            // disagrees with the saved checkpoint.
            Some(checkpoint) => check_checkpoint(attester.chain.as_ref(), checkpoint)
                .await
                .context("failed to check the saved checkpoint against the Miden node")?,
            // A new store starts from the pinned anchor: it is the first block scanned and the
            // first checkpoint.
            None => attester
                .save_block(&block)
                .context("failed to save the trusted anchor as the first checkpoint")?,
        }
        for (note_id, reason) in attester.store.burn_exclusions()? {
            info!(%note_id, %reason, store = %attester.config.store_path().display(),
                faucet = %attester.config.faucet_account_id(),
                "burn remains persistently excluded from automatic withdrawal work");
        }
        Ok(attester)
    }

    /// Takes commands from the admin listener until `shutdown` is cancelled.
    pub(crate) fn attach_admin(
        &mut self,
        receiver: tokio::sync::mpsc::Receiver<crate::admin::Command>,
        shutdown: CancellationToken,
    ) {
        self.admin = Some(receiver);
        self.admin_shutdown = shutdown;
    }

    /// Handles the admin commands already queued, up to [`ADMIN_COMMANDS_PER_CHECKPOINT`].
    ///
    /// A cycle calls this before each block, burn and saved submission, so an operator waits for
    /// one step of the cycle rather than the whole of it.
    pub(crate) async fn admin_checkpoint(&mut self) {
        if self.admin.is_none() || self.admin_shutdown.is_cancelled() {
            return;
        }
        // Ready chain futures must still give the admin listener a chance to enqueue work.
        tokio::task::yield_now().await;
        for _ in 0..ADMIN_COMMANDS_PER_CHECKPOINT {
            if self.admin_shutdown.is_cancelled() {
                break;
            }
            let command = match self.admin.as_mut().expect("enabled inbox").try_recv() {
                Ok(command) => command,
                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => break,
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                    self.admin = None;
                    break;
                }
            };
            self.handle_admin(command);
        }
    }

    /// Runs one admin command against the store and sends the result back to the listener.
    ///
    /// Skips the command if its deadline has already passed or the listener dropped its reply
    /// receiver. A client disconnect alone does not cancel an admitted command.
    fn handle_admin(&mut self, command: crate::admin::Command) {
        use crate::admin::{HoldsPage, Operation, Released};
        if self.admin_shutdown.is_cancelled() || command.abandoned() {
            return;
        }
        let _span = info_span!(parent: None, "attester.admin").entered();
        // The listener answers a store failure with a fixed message, so its detail is reported
        // here.
        let report = |error| {
            if let ReleaseError::Store(detail) = error {
                let failure = Failure::new(Actionable("store"), detail);
                failure.report("admin store operation failed");
                ReleaseError::Store(failure.error)
            } else {
                error
            }
        };
        match command.operation {
            Operation::List(after, reply) => {
                let result = self
                    .store
                    .holds_page(after)
                    .map(|mut holds| {
                        // One hold past the page means another page follows; the last hold
                        // shown is its cursor.
                        let next_after = if holds.len() > HOLDS_PAGE {
                            holds.truncate(HOLDS_PAGE);
                            holds.last().map(|hold| hold.note_id.clone())
                        } else {
                            None
                        };
                        HoldsPage {
                            faucet_account_id: self.config.faucet_account_id().to_hex(),
                            trusted_anchor_block: self.config.trusted_anchor_block().as_u32(),
                            trusted_anchor_commitment: self
                                .config
                                .trusted_anchor_commitment()
                                .to_hex(),
                            holds,
                            next_after,
                        }
                    })
                    .map_err(ReleaseError::from)
                    .map_err(report);
                let _ = reply.send(result);
            }
            Operation::ExcludeBurn(note_id, reason, reply) => {
                let result = self.store.exclude_burn(note_id, &reason).map_err(|error| {
                    if let crate::store::ExclusionError::Store(detail) = error {
                        let failure = Failure::new(Actionable("store"), detail);
                        failure.report("admin store operation failed");
                        crate::store::ExclusionError::Store(failure.error)
                    } else {
                        error
                    }
                });
                if result.is_ok() {
                    info!(%note_id, reason = reason.trim(),
                        "burn is persistently excluded; payment is not confirmed");
                }
                let _ = reply.send(result);
            }
            Operation::Release(selection, reply) => {
                let result = self
                    .store
                    .release_checked(&selection)
                    .map(|(burns, withdrawals)| {
                        info!(
                            note_id = %selection.note_id,
                            event_seq = selection.expected_event_seq,
                            burns,
                            withdrawals,
                            "operator released a hold"
                        );
                        Released { burns, withdrawals }
                    })
                    .map_err(report);
                let _ = reply.send(result);
            }
        }
    }

    /// Drives cycles until `shutdown` is cancelled. A cancellation cuts the sleep between cycles
    /// short but never interrupts a running cycle, so the store is always left at a cycle boundary.
    /// A store failure aborts only this cycle; the next one runs after the usual pause. After
    /// Circle answers 429, that pause doubles each cycle, up to a minute, until a cycle passes
    /// without one. A diverged chain ends the run with its error. Admin commands are handled as
    /// they arrive during the pause, and between the steps of a cycle.
    ///
    /// Each cycle is an `attester.cycle` span with no parent, carrying the cycle's progress.
    pub async fn run(&mut self, shutdown: CancellationToken) -> anyhow::Result<()> {
        let export = self.config.export().cloned().map(ExportRuntime::start);
        self.run_with_runtime(shutdown, export).await
    }

    #[cfg(test)]
    pub(crate) async fn run_with_exporter(
        &mut self,
        shutdown: CancellationToken,
        exporter: crate::export::Exporter,
    ) -> anyhow::Result<()> {
        self.run_with_runtime(shutdown, Some(ExportRuntime::with_exporter(exporter)))
            .await
    }

    async fn run_with_runtime(
        &mut self,
        shutdown: CancellationToken,
        mut export: Option<ExportRuntime>,
    ) -> anyhow::Result<()> {
        let result = self.run_cycles(&shutdown, &mut export).await;
        if let Some(export) = export {
            export.shutdown().await;
        }
        // Closing the inbox answers any command still queued as unavailable.
        self.admin = None;
        result
    }

    async fn run_cycles(
        &mut self,
        shutdown: &CancellationToken,
        export: &mut Option<ExportRuntime>,
    ) -> anyhow::Result<()> {
        let mut pause = self.config.poll_interval();
        while !shutdown.is_cancelled() {
            if let Some(export) = export.as_mut() {
                export.checkpoint(&mut self.store);
            }
            self.admin_checkpoint().await;
            let mut rate_limited = false;
            self.traced_cycle(&mut rate_limited).await?;
            if let Some(export) = export.as_mut() {
                export.checkpoint(&mut self.store);
            }
            pause = if rate_limited {
                pause
                    .saturating_mul(2)
                    .min(MAX_RATE_LIMITED_PAUSE)
                    .max(self.config.poll_interval())
            } else {
                self.config.poll_interval()
            };
            let wake_at = tokio::time::Instant::now() + pause;
            loop {
                // Shutdown and the next cycle come before a queued command, so admin traffic
                // cannot postpone either.
                let export_at = export.as_ref().map_or(wake_at, ExportRuntime::next_tick);
                let command = tokio::select! {
                    biased;
                    () = shutdown.cancelled() => break,
                    () = tokio::time::sleep_until(wake_at) => break,
                    () = tokio::time::sleep_until(export_at), if export.is_some() => {
                        export.as_mut().expect("enabled exporter").checkpoint(&mut self.store);
                        continue;
                    }
                    command = async { self.admin.as_mut().expect("enabled inbox").recv().await }, if self.admin.is_some() => command,
                };
                match command {
                    Some(command) => self.handle_admin(command),
                    // The listener has stopped; the attester carries on without it.
                    None => self.admin = None,
                }
            }
        }
        Ok(())
    }

    /// Runs one cycle in its `attester.cycle` span, logs how it ended and writes its progress on the
    /// span. Returns the error that ends the run, which is a diverged chain.
    #[instrument(
        name = "attester.cycle",
        parent = None,
        skip_all,
        fields(
            block.number = Empty,
            tip.number = Empty,
            tip.stale_duration_secs = Empty,
            burns.held.count = Empty,
            burns.excluded.count = Empty,
            withdrawals.held.count = Empty,
            withdrawals.failed.count = Empty,
            withdrawals.pending.count = Empty,
            burns.unfinished.count = Empty,
            burns.unfinished.oldest_age_blocks = Empty,
            withdrawals.limit.count = Empty,
            withdrawals.limit.note_id = Empty,
            withdrawals.limit.retry_at = Empty,
        )
    )]
    async fn traced_cycle(&mut self, rate_limited: &mut bool) -> anyhow::Result<()> {
        let outcome = self.cycle(rate_limited).await;
        let progress = self.record_progress(&Span::current());
        finish_cycle(outcome, progress)
    }

    /// Runs one cycle on its own; a 429 from an earlier cycle does not carry over.
    #[cfg(test)]
    pub async fn run_one_cycle(&mut self) -> anyhow::Result<CycleReport> {
        self.cycle(&mut false)
            .await
            .map_err(|failure| failure.error)
    }

    /// Circle's 429 sets `rate_limited`: the rest of the cycle then leaves Circle alone, and
    /// [`Self::run`] reads it to pace the next cycle.
    ///
    /// Discovery, recovery, submission and polling each run in a child span of their own, opened
    /// every cycle even when the phase has nothing to do.
    ///
    /// Every error that stops a cycle without being discovery's is the store's.
    async fn cycle(&mut self, rate_limited: &mut bool) -> Result<CycleReport, Failure> {
        let discovered = self
            .discover_burns()
            .instrument(info_span!("attester.discover"))
            .await;
        let (proof_lag_block, discover) = discovery_outcome(discovered)?;

        let (to_recover, to_poll) = self.snapshot_submissions().classify(Actionable("store"))?;
        let fresh_burns = match proof_lag_block {
            Some(block) => self.ready_burns(block).classify(Actionable("store"))?,
            None => Vec::new(),
        };

        self.advance_submissions(to_recover, rate_limited)
            .instrument(info_span!("attester.recover"))
            .await
            .context("recovery stopped")
            .classify(Actionable("store"))?;
        let submit = self
            .submit_withdrawals(fresh_burns, rate_limited)
            .instrument(info_span!("attester.submit"))
            .await
            .context("submission stopped")
            .classify(Actionable("store"))?;
        self.advance_submissions(to_poll, rate_limited)
            .instrument(info_span!("attester.poll"))
            .await
            .context("polling stopped")
            .classify(Actionable("store"))?;
        Ok(CycleReport { discover, submit })
    }

    /// Writes the cycle's progress on its span: the last verified block, the node's tip and how
    /// long ago the verified block was made, then the held, failed, pending and unfinished work.
    /// Every field but the tip is written each cycle, zeros included, so the alerts always find
    /// them; the tip is left out when discovery could not read it.
    fn record_progress(&self, span: &Span) -> anyhow::Result<()> {
        let verified = self.checkpoint()?;
        let progress = self.store.progress()?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        let oldest_age_blocks = progress.oldest_unfinished_burn.map_or(0, |block| {
            verified.block_num().as_u32().saturating_sub(block.as_u32())
        });
        span.record("block.number", verified.block_num().as_u32());
        if let Some(tip) = self.node_tip {
            span.record("tip.number", tip.as_u32());
        }
        span.record(
            "tip.stale_duration_secs",
            now.saturating_sub(u64::from(verified.timestamp())),
        );
        span.record("burns.held.count", progress.burns_held);
        span.record("burns.excluded.count", progress.burns_excluded);
        span.record("withdrawals.held.count", progress.withdrawals_held);
        span.record("withdrawals.failed.count", progress.withdrawals_failed);
        span.record("withdrawals.pending.count", progress.withdrawals_pending);
        span.record("burns.unfinished.count", progress.burns_unfinished);
        span.record("burns.unfinished.oldest_age_blocks", oldest_age_blocks);
        span.record("withdrawals.limit.count", progress.withdrawal_limit_waiting);
        if let Some(wait) = self.store.first_limit_wait()? {
            span.record("withdrawals.limit.note_id", wait.note_id.to_hex());
            span.record("withdrawals.limit.retry_at", wait.retry_at);
        }
        Ok(())
    }

    /// Loads the saved submissions to recover and to poll before anything changes their status,
    /// so work that expires or is newly submitted in this cycle waits for the next one.
    fn snapshot_submissions(&self) -> anyhow::Result<(Vec<SavedSubmission>, Vec<SavedSubmission>)> {
        Ok((
            self.store.submissions_to_recover()?,
            self.store.submissions_to_poll()?,
        ))
    }

    /// The header of the last block this store authenticated. Startup saves the trusted anchor as
    /// the first one, so a running attester always has it.
    fn checkpoint(&self) -> anyhow::Result<BlockHeader> {
        self.store.checkpoint()?.context(INVALID)
    }

    /// Authenticates the blocks committed since the saved checkpoint, each against the one before
    /// it. Each block's burn candidates and faucet consumptions are saved together with the
    /// checkpoint moved past it, one block per store transaction, so a crash never skips or
    /// half-records a block. Returns the node's proof-lag height, the bound for withdrawal
    /// readiness.
    pub(crate) async fn discover_burns(&mut self) -> Result<BlockNumber, DiscoverError> {
        self.node_tip = None;
        let mut last_verified_header = self.checkpoint()?;
        let scan_limits = self
            .chain
            .scan_limits()
            .await
            .map_err(DiscoverError::Chain)?;
        let tip = scan_limits.latest_committed_block;
        self.node_tip = Some(tip);
        if tip < last_verified_header.block_num() {
            // The anchor is trusted because it was pinned, not because this node led up to it, so
            // a node short of it has merely not caught up yet. A node behind a block authenticated
            // since is no longer on that chain.
            if last_verified_header.block_num() == self.config.trusted_anchor_block() {
                return Ok(scan_limits.proof_lag_block);
            }
            return Err(DiscoverError::ChainDiverged);
        }
        if tip == last_verified_header.block_num() {
            // No new block to authenticate, so compare the saved checkpoint with the node's block
            // at that height: a same-height fork shows up only there.
            check_checkpoint(self.chain.as_ref(), &last_verified_header).await?;
            return Ok(scan_limits.proof_lag_block);
        }

        // Every available block is authenticated. Withdrawal readiness separately requires
        // verified depth.
        for block_num in block_range(last_verified_header.block_num().child(), tip) {
            self.admin_checkpoint().await;
            let block = self
                .fetch_and_verify_block(block_num, &last_verified_header)
                .await?;
            self.save_block(&block)?;
            last_verified_header = block.header().clone();
        }

        Ok(scan_limits.proof_lag_block)
    }

    /// Records one authenticated block: its new candidates, the burns its faucet transactions
    /// consumed, and the checkpoint moved past it, in a single store transaction.
    fn save_block(&mut self, block: &SignedBlock) -> Result<(), DiscoverError> {
        let (new_burn_notes, new_burns) =
            find_burns_in_block(block, self.config.faucet_account_id(), &self.store)?;
        // Save this block atomically; a later RPC failure must not discard its progress.
        self.store
            .save_scan_progress(&new_burn_notes, &new_burns, block.header())?;
        Ok(())
    }

    async fn fetch_and_verify_block(
        &self,
        block_num: BlockNumber,
        last_verified_header: &BlockHeader,
    ) -> Result<SignedBlock, DiscoverError> {
        let block = self
            .chain
            .block_by_number(block_num)
            .await
            .map_err(DiscoverError::Chain)?;
        if block.header().block_num() != block_num
            || block.validate(Some(last_verified_header)).is_err()
        {
            return Err(DiscoverError::ChainDiverged);
        }
        Ok(block)
    }

    /// Loads the discovered burns that reached the configured waiting depth.
    pub(crate) fn ready_burns(
        &self,
        proof_lag_block: BlockNumber,
    ) -> anyhow::Result<Vec<DiscoveredBurn>> {
        self.store.burns_ready_for_withdrawal(
            proof_lag_block,
            self.config.minimum_finality_depth_blocks(),
        )
    }

    /// A limit waiter blocks later burns until its wait ends. Check the store each time because
    /// an earlier attempt may have cleared a wait or created a new one.
    pub(crate) fn limit_allows(&mut self, note_id: NoteId) -> anyhow::Result<bool> {
        let Some(wait) = self.store.first_limit_wait()? else {
            return Ok(true);
        };
        if wait.note_id != note_id {
            let block = self.store.burn_creation_block(note_id)?.as_u32();
            return Ok((block, note_id.to_bytes()) < (wait.creation_block, wait.note_id.to_bytes()));
        }
        let now = SystemTime::now();
        if now
            .duration_since(UNIX_EPOCH)
            .context("system clock is before the Unix epoch")?
            .as_secs()
            < u64::try_from(wait.retry_at).context(INVALID)?
        {
            return Ok(false);
        }
        let policy = self
            .config
            .withdrawal_limit()
            .context("withdrawal limit settings are missing")?;
        self.store
            .advance_limit_retry(note_id, policy.retry_at(now)?)?;
        Ok(true)
    }

    /// Takes eligible burns through prepare, verify, sign and submit. A limit wait stops later
    /// burns; other nonfatal failures leave them eligible to proceed. A store error or 429 stops
    /// further Circle requests in this cycle.
    /// Other prepare 400s hold the burn. A forwarded or redeposited burn is also held if its
    /// amount is no larger than the fee cap for the second leg.
    async fn submit_withdrawals(
        &mut self,
        burns: Vec<DiscoveredBurn>,
        rate_limited: &mut bool,
    ) -> Result<Result<(), SubmitError>, SubmitError> {
        let mut first_error = None;
        for burn in burns {
            self.admin_checkpoint().await;
            // The selection predates this checkpoint; exclusion takes effect before more work.
            if self.store.is_excluded(burn.note_id())? {
                continue;
            }
            if *rate_limited || !self.limit_allows(burn.note_id())? {
                break;
            }
            match self.attempt_withdrawal(&burn, rate_limited).await {
                Ok(()) => {}
                Err(error) if error.is_fatal() => return Err(error),
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        Ok(first_error.map_or(Ok(()), Err))
    }

    /// Makes the burn wait when Circle's reply is a withdrawal-limit rejection, and returns whether
    /// it was one. `submission` is the saved request the reply answers, when it answers a POST.
    pub(crate) fn wait_for_withdrawal_limit(
        &mut self,
        note_id: NoteId,
        status: StatusCode,
        body: &[u8],
        submission: Option<(&SavedSubmission, SubmissionAttempt)>,
    ) -> Result<bool, SubmitError> {
        let Some(policy) = self
            .config
            .withdrawal_limit()
            .filter(|policy| is_withdrawal_limit(status, body, &policy.message_prefix))
        else {
            return Ok(false);
        };
        let retry_at = policy.retry_at(SystemTime::now())?;
        Span::current().record_failure(Transient("withdrawal_limit"));
        warn!(%note_id, retry_at, circle_message = circle_message(body), "waiting for Circle's withdrawal limit");
        self.store
            .record_limit_rejection(note_id, retry_at, body, submission)?;
        Ok(true)
    }

    /// Withdraws one burn in its own `attester.withdraw` span, so its failure lands there and never
    /// on the submission phase's span. A failure that is not fatal holds the burn when it calls for
    /// a hold, and is logged; a fatal one is returned for the cycle to stop on.
    #[instrument(name = "attester.withdraw", skip_all, fields(note.id = %burn.note_id()))]
    async fn attempt_withdrawal(
        &mut self,
        burn: &DiscoveredBurn,
        rate_limited: &mut bool,
    ) -> Result<(), SubmitError> {
        let Err(error) = self.withdraw(burn, rate_limited).await else {
            return Ok(());
        };
        if error.is_fatal() {
            return Err(error);
        }
        if let SubmitError::Prepare(CircleError::UnexpectedPrepareStatus { status, body }) = &error
        {
            if self.wait_for_withdrawal_limit(burn.note_id(), *status, body, None)? {
                return Ok(());
            }
        }
        let (hold, response, message) = burn_hold(&error);
        // Logged before the hold is written, so a failed write cannot lose the failure.
        Span::current().record_error(&error);
        error!(
            note_id = %burn.note_id(),
            error = &error as &dyn std::error::Error,
            hold_reason = ?hold,
            circle_message = message.as_deref(),
            "withdrawal failed before submission"
        );
        if let Some(reason) = hold {
            self.store.hold_burn(burn.note_id(), reason, response)?;
        }
        Err(error)
    }

    /// Prepares one burn's withdrawal with Circle, verifies the reply, signs it and submits it.
    async fn withdraw(
        &mut self,
        burn: &DiscoveredBurn,
        rate_limited: &mut bool,
    ) -> Result<(), SubmitError> {
        let forwarding_fee = self
            .config
            .forwarding_max_fee(burn.items().dest_domain.as_u32())
            .ok_or(VerifyError::UnsupportedDestination)?;
        let prepared = self
            .circle
            .prepare_withdrawal(burn, forwarding_fee)
            .await
            .inspect_err(|error| {
                *rate_limited |= matches!(error, CircleError::RateLimited { .. });
            })?;
        let verified = prepared.verify(burn, &self.config)?;
        let signed = verified.sign(&self.signers).await?;
        self.submit_signed_withdrawal(&signed, rate_limited).await
    }
}

/// Lists every held burn and held withdrawal in an existing store. Only the store is opened: no
/// Miden node, Circle service or signer is contacted.
pub fn list_holds(
    path: &Path,
    faucet_account_id: AccountId,
    anchor_block: BlockNumber,
    anchor_commitment: Word,
) -> anyhow::Result<Vec<Hold>> {
    open_existing(path, faucet_account_id, anchor_block, anchor_commitment)?.holds()
}

/// Releases the named holds in an existing store, and returns how many burns and withdrawals it
/// released. Only the store is opened: no Miden node, Circle service or signer is contacted.
pub fn release_holds(
    path: &Path,
    faucet_account_id: AccountId,
    anchor_block: BlockNumber,
    anchor_commitment: Word,
    note_ids: &[NoteId],
) -> anyhow::Result<(usize, usize)> {
    open_existing(path, faucet_account_id, anchor_block, anchor_commitment)?.release_holds(note_ids)
}

/// The existing store at `path`, checked against its faucet and trusted anchor; never created here.
fn open_existing(
    path: &Path,
    faucet_account_id: AccountId,
    anchor_block: BlockNumber,
    anchor_commitment: Word,
) -> anyhow::Result<Store> {
    Store::open_existing(
        path,
        faucet_account_id,
        TrustedAnchor {
            block_num: anchor_block,
            commitment: anchor_commitment,
        },
    )
}

/// Successful discovery returns the proof-lag height. A chain read failure lets recovery and
/// polling continue without new burns. A store error stops the cycle, and a chain divergence stops
/// the service.
fn discovery_outcome(
    discover: Result<BlockNumber, DiscoverError>,
) -> Result<(Option<BlockNumber>, Result<(), DiscoverError>), Failure> {
    match discover {
        Ok(proof_lag_block) => Ok((Some(proof_lag_block), Ok(()))),
        Err(error @ DiscoverError::Chain(_)) => Ok((None, Err(error))),
        Err(error @ (DiscoverError::Store(_) | DiscoverError::ChainDiverged)) => {
            Err(Failure::classified(error).context("discovery stopped"))
        }
    }
}

/// Logs how a cycle ended, inside its `attester.cycle` span. That span is marked failed only when
/// the cycle as a whole could not do its work: discovery failed, the chain diverged or the store
/// failed. A failure confined to one burn or one withdrawal leaves it alone. Returns the error that
/// ends the run, which is a diverged chain.
fn finish_cycle(
    outcome: Result<CycleReport, Failure>,
    progress: anyhow::Result<()>,
) -> anyhow::Result<()> {
    if let Err(error) = &progress {
        error!(error = %format_args!("{error:#}"), "could not read the cycle's progress");
    }
    match outcome {
        Ok(CycleReport {
            discover: Ok(()), ..
        }) => {
            if progress.is_err() {
                Span::current().record_failure(Actionable("store"));
            }
            Ok(())
        }
        Ok(CycleReport {
            discover: Err(error),
            ..
        }) => {
            Failure::classified(error)
                .report("discovery failed; new signing paused for this cycle");
            Ok(())
        }
        Err(failure) => {
            if matches!(
                failure.error.downcast_ref::<DiscoverError>(),
                Some(DiscoverError::ChainDiverged)
            ) {
                failure.report("chain diverged; stopping the attester");
                return Err(failure.error);
            }
            failure.report("cycle stopped; retrying after the pause between cycles");
            Ok(())
        }
    }
}

/// The hold that a failure before submission puts on its burn, its HTTP evidence, and Circle's
/// message for the log.
pub(crate) fn burn_hold(
    error: &SubmitError,
) -> (Option<BurnHoldReason>, Option<(u16, &[u8])>, Option<String>) {
    match error {
        // A 400 is Circle refusing to prepare this burn.
        SubmitError::Prepare(CircleError::UnexpectedPrepareStatus { status, body })
            if *status == StatusCode::BAD_REQUEST =>
        {
            (
                Some(BurnHoldReason::PrepareRejected),
                Some((status.as_u16(), body)),
                circle_message(body),
            )
        }
        // A burn no larger than the configured fee cap of its CCTP or redeposit leg cannot pay it
        // even without a Circle fee, so it fails the same way every cycle until that cap changes.
        SubmitError::Verification(VerifyError::TooSmallToForward) => {
            (Some(BurnHoldReason::TooSmallToForward), None, None)
        }
        // Any other failure, including a reply that fails our other checks, is tried again next
        // cycle.
        _ => (None, None, None),
    }
}

fn block_range(start: BlockNumber, end: BlockNumber) -> impl Iterator<Item = BlockNumber> {
    (start.as_u32()..=end.as_u32()).map(BlockNumber::from)
}

/// Fails with a divergence when the node's block at the checkpoint's height is another block.
async fn check_checkpoint(
    chain: &dyn ChainReader,
    checkpoint: &BlockHeader,
) -> Result<(), DiscoverError> {
    let block = chain
        .block_by_number(checkpoint.block_num())
        .await
        .map_err(DiscoverError::Chain)?;
    if block.header().commitment() != checkpoint.commitment() {
        return Err(DiscoverError::ChainDiverged);
    }
    Ok(())
}

/// Collects the block's structurally valid burn notes and the candidates its faucet transactions
/// consumed. Reads candidates from earlier blocks out of the store and writes nothing.
fn find_burns_in_block(
    block: &SignedBlock,
    faucet_account_id: miden_protocol::account::AccountId,
    store: &Store,
) -> anyhow::Result<(Vec<BurnCandidate>, Vec<DiscoveredBurn>)> {
    let mut new_burn_notes = Vec::new();
    let mut new_burns = Vec::new();
    let block_num = block.header().block_num();
    // Discovery observes public notes retained in committed block output batches.
    for (_, output_note) in block
        .body()
        .output_note_batches()
        .iter()
        .flat_map(|batch| batch.iter())
    {
        let OutputNote::Public(note) = output_note else {
            continue;
        };
        let Ok(candidate) = BurnCandidate::new(note.clone(), block_num, faucet_account_id) else {
            continue;
        };
        // The same note published again has the same id and bytes: there is nothing new to save.
        if store.note_known(candidate.note_id())? {
            continue;
        }
        new_burn_notes.push(candidate);
    }

    // Transaction headers from this validated block authenticate the consuming account and its
    // input nullifiers. Do not use `created_nullifiers`, which `validate` does not authenticate.
    for transaction in block.body().transactions().as_slice() {
        if transaction.account_id() != faucet_account_id {
            continue;
        }
        // Input notes expose nullifiers: match them against the notes saved from earlier blocks.
        // A note created and consumed in the same block is erased from the block's output notes,
        // so this block's own notes never match.
        for input_note in transaction.input_notes().iter() {
            let Some(candidate) = store.candidate_by_nullifier(input_note.nullifier())? else {
                continue;
            };
            new_burns.push(candidate.into_discovered(block_num));
        }
    }

    Ok((new_burn_notes, new_burns))
}

#[cfg(test)]
mod tests {
    use opentelemetry::trace::{Status, TracerProvider as _};
    use opentelemetry::KeyValue;
    use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider};
    use tracing_opentelemetry::OpenTelemetryLayer;
    use tracing_subscriber::layer::SubscriberExt as _;

    use super::*;

    #[test]
    fn progress_errors_do_not_replace_cycle_errors() {
        for (discover, progress_fails, expected) in [
            (
                Err(DiscoverError::ChainDiverged),
                true,
                Some(Integrity("chain_diverged")),
            ),
            (
                Err(DiscoverError::Chain(ChainError::Unavailable)),
                true,
                Some(Transient("chain_read")),
            ),
            (Ok(()), true, Some(Actionable("store"))),
            (Ok(()), false, None),
        ] {
            let stops = matches!(&discover, Err(DiscoverError::ChainDiverged));
            let outcome = match discover {
                Err(error @ DiscoverError::ChainDiverged) => Err(Failure::classified(error)),
                discover => Ok(CycleReport {
                    discover,
                    submit: Ok(()),
                }),
            };
            let progress = if progress_fails {
                Err(anyhow::anyhow!("could not read the store"))
            } else {
                Ok(())
            };
            let exporter = InMemorySpanExporter::default();
            let provider = SdkTracerProvider::builder()
                .with_simple_exporter(exporter.clone())
                .build();
            let subscriber = tracing_subscriber::registry()
                .with(OpenTelemetryLayer::new(provider.tracer("test")));
            let result = tracing::subscriber::with_default(subscriber, || {
                info_span!(parent: None, "attester.cycle").in_scope(|| {
                    info_span!("attester.discover").in_scope(|| {});
                    finish_cycle(outcome, progress)
                })
            });
            if stops {
                assert!(matches!(
                    result.unwrap_err().downcast_ref::<DiscoverError>(),
                    Some(DiscoverError::ChainDiverged)
                ));
            } else {
                result.unwrap();
            }

            let spans = exporter.get_finished_spans().unwrap();
            let cycle = spans
                .iter()
                .find(|span| span.name == "attester.cycle")
                .unwrap();
            let failures: Vec<_> = cycle
                .attributes
                .iter()
                .filter(|attribute| attribute.key.as_str().starts_with("failure."))
                .cloned()
                .collect();
            if let Some(class) = expected {
                assert_eq!(cycle.status, Status::error(class.kind()));
                assert_eq!(
                    failures,
                    [
                        KeyValue::new("failure.class", <&'static str>::from(class)),
                        KeyValue::new("failure.kind", class.kind()),
                    ]
                );
            } else {
                assert_eq!(cycle.status, Status::Unset);
                assert!(failures.is_empty());
            }
        }
    }
}
