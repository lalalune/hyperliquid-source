use node115_digest_reference_handoff::timer::VoteHistory;

fn main() {
    std::hint::black_box(VoteHistory::split_off as fn(&mut VoteHistory, u64) -> VoteHistory);
}
