use node_runtime::peer_sync::NvExecution;
use node115_consensus::{
    BlockProposerProvider, ProposerScheduleHistory,
    nested_certificate::history::{Rounds, StakeHistory},
};
fn main() {
    let mut state = NvExecution {
        context: node115_consensus::Context {
            pair: [3, 11],
            quorum_fraction_bits: 0,
        },
        history: StakeHistory::new(Rounds::tree([]), 0, 0, 0),
        proposers: ProposerScheduleHistory::default(),
    };
    for jailed_present in [false, true] {
        if jailed_present {
            state.proposers.jailed_snapshots.push((0, vec![]));
        }
        state.history.warnings.set(0);
        let result = state.proposers.proposer_for_block(7, 2000);
        println!(
            "jailed_present={jailed_present} result={result:?} warnings={}",
            state.history.warnings.get()
        );
    }
}
