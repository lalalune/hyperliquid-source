// The outer projection discards the key. A decided record can still have
// outstanding votes for other payloads.
pub mod tally {
    use super::*;

    pub fn count<K: Ord, D: Ord, A: Ord + Clone, B: Ord + Clone, V: Clone>(
        records: &L1Map<K, Record<D, A, B, V>>,
        voter: &Signer<A, B>,
    ) -> usize {
        records
            .iter()
            .map(|(_, record)| record)
            .map(|record| {
                let decision = record.done();
                record
                    .votes
                    .iter()
                    .filter(|(payload, voters)| {
                        decision != Some(*payload) && voters.contains(voter)
                    })
                    .count()
            })
            .sat_sum()
    }
}
