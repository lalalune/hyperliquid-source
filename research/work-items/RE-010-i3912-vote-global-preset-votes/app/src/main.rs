use ext::{State, StateA, StateB, Vote};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Chain byte 3 gets two fixed votes, every other chain none.
#[inline(always)]
fn preset_votes<const CHAIN_AT: usize>(state: &State<CHAIN_AT>) -> Vec<Vote> {
    if state.chain != 3 {
        return vec![];
    }
    vec![Vote::Text("io".to_string(), 50_000), Vote::Numbers(1, 150_000_000_000_000, 300_000_000_000_000)]
}

#[inline(never)]
fn preset_votes_a(state: &StateA) -> Vec<Vote> {
    preset_votes(state)
}

#[inline(never)]
fn preset_votes_b(state: &StateB) -> Vec<Vote> {
    preset_votes(state)
}

fn main() {
    std::hint::black_box(preset_votes_a as fn(&StateA) -> Vec<Vote>);
    std::hint::black_box(preset_votes_b as fn(&StateB) -> Vec<Vote>);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_chain_three_has_votes() {
        for chain in 0..=255 {
            let votes = preset_votes_a(&State { before: [0; 0xb9a], chain });
            assert_eq!(votes, preset_votes_b(&State { before: [0; 0x170a], chain }));
            assert_eq!(votes.len(), if chain == 3 { 2 } else { 0 });
        }
        let votes = preset_votes_a(&State { before: [0; 0xb9a], chain: 3 });
        assert_eq!(votes[0], Vote::Text("io".into(), 50_000));
        assert_eq!(std::mem::size_of::<Vote>(), 240);
    }
}
