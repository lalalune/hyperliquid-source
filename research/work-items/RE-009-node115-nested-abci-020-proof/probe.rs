// Offline adapter only. Emit rows from the existing child, including every
// possible byte in each digest position over the full set of inputs.
use node115_digest_reference_handoff::ReferenceRow;
use node115_quorum_line::quorum_log_line;

fn main() {
    let mut heights = vec![0, u64::MAX];
    for power in 0..=19 {
        let n = 10_u64.pow(power);
        heights.extend([n - 1, n, n + 1]);
    }
    for i in 0..256 {
        let row = ReferenceRow {
            height: heights[i % heights.len()],
            digest: core::array::from_fn(|j| (i + 17 * j) as u8),
            members: Default::default(),
        };
        print!("{}", quorum_log_line(&row));
    }
}
