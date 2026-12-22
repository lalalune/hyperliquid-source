use evm::keccak256;
use evm_rpc::handlers::{log_matches, LogAdmission, RpcLog};

/// Three byte offsets and single-bit masks per candidate.
struct Probe([(usize, u8); 3]);

impl Probe {
    fn new<const N: usize>(value: &[u8; N]) -> Self {
        let hash = keccak256(value);
        Self([0, 2, 4].map(|i| {
            let n = u16::from_be_bytes([hash[i], hash[i + 1]]) & 2047;
            (255 - usize::from(n / 8), 1 << (n % 8))
        }))
    }

    fn present(&self, header: &[u8; 256]) -> bool {
        self.0
            .iter()
            .all(|&(offset, mask)| header[offset] & mask != 0)
    }
}

/// Compile once per admitted query. Caller supplies already range/hash-selected rows.
pub struct Filter<'a> {
    query: &'a LogAdmission,
    groups: [Vec<Probe>; 5],
}

impl<'a> Filter<'a> {
    pub fn new(query: &'a LogAdmission) -> Self {
        let groups = std::array::from_fn(|i| {
            if i == 0 {
                query.addresses.iter().map(Probe::new).collect()
            } else {
                query.topics[i - 1].iter().map(Probe::new).collect()
            }
        });
        Self { query, groups }
    }

    /// The callback visits receipts only for a bloom hit. Return transaction
    /// and block-wide log indexes alongside the original receipt log.
    pub fn select<'r>(
        &self,
        header: &[u8; 256],
        receipts: impl FnOnce() -> &'r [Vec<RpcLog>],
    ) -> Vec<(u64, u64, &'r RpcLog)> {
        if !self
            .groups
            .iter()
            .all(|group| group.is_empty() || group.iter().any(|probe| probe.present(header)))
        {
            return Vec::new();
        }
        let mut hits = Vec::new();
        let mut index = 0u64;
        for (tx, logs) in receipts().iter().enumerate() {
            for log in logs {
                if log_matches(
                    &self.query.addresses,
                    &self.query.topics,
                    &log.address,
                    &log.topics,
                ) {
                    hits.push((tx as u64, index, log));
                }
                index = index.saturating_add(1);
            }
        }
        hits
    }
}
