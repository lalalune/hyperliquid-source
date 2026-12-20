//! Mempool size record at the end of the #115 state step, 0x2e0f4b3..0x2e0f8e8.
use super::{
    HotStuffVoteState, PackedDateTime, proposal_order::ProposalOrderKey,
    request::state::RequestBook,
};

/// Incomplete input in the size-only projection of the primary batch map.
/// The native row always contains its arrival.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MissingArrival(pub [u8; 32]);

/// Logical fields of the "Size stats" tuple in emission order.
/// The final vector borrows a transaction hash and arrival for every
/// proposable transaction. Equal timestamps preserve map iteration order.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct MempoolSizeStats<'a> {
    pub committed_tx_hashes: usize,
    pub proposable_txs: usize,
    pub unproposable_txs: usize,
    pub blocks: usize,
    pub certified_hashes: usize,
    pub rpc_requests: usize,
    pub arrivals: Vec<(&'a [u8; 32], &'a PackedDateTime)>,
}

impl HotStuffVoteState {
    /// Call before request pruning, using a separate clock for each operation.
    /// The timer at state +0x390 fires on first use or strictly after 60 s.
    /// Both the supplied clock and prior report time must be valid packed values.
    ///
    /// Returns an error without advancing the timer if the offline model has
    /// only a size for any primary batch. No metadata is needed on a skipped step.
    pub fn size_stats_if_due(
        &self,
        requests: &RequestBook,
        last_report: &mut Option<PackedDateTime>,
        now: PackedDateTime,
    ) -> Result<Option<MempoolSizeStats<'_>>, MissingArrival> {
        if let Some((date, seconds, nanos)) = *last_report
            && date != 0
            && ProposalOrderKey(now.0, now.1, now.2)
                <= ProposalOrderKey(date, seconds, nanos).after_seconds(60)
        {
            return Ok(None);
        }

        // 0x2346b80 projects the first map only. The model keeps its arrival
        // prefix in batch_meta, which can also contain keys from the second map.
        let mut arrivals = Vec::with_capacity(self.local_tx_sizes.len());
        for key in self.local_tx_sizes.keys() {
            let arrival = self
                .batch_meta
                .get(key)
                .and_then(|meta| meta.arrival.as_ref())
                .ok_or(MissingArrival(*key))?;
            arrivals.push((key, arrival));
        }
        arrivals.sort_by_key(|&(_, arrival)| *arrival);
        *last_report = Some(now);
        Ok(Some(MempoolSizeStats {
            committed_tx_hashes: self.excluded_batches.len(),
            proposable_txs: self.local_tx_sizes.len(),
            unproposable_txs: self.fallback_tx_sizes.len(),
            blocks: self.pending_blocks.len(),
            certified_hashes: self.certified_blocks.len(),
            rpc_requests: requests.len(),
            arrivals,
        }))
    }
}
