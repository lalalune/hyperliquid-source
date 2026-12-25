// SPDX-License-Identifier: MIT
#[path = "../tree_weight.rs"]
mod tree_weight;
use node115_tree_next::{Node, State};
use tree_weight::{tree_weight_decision, FoldBoundary};

#[test]
fn caller_and_iterator_transcripts() {
    let rows = include_str!(
        "../../../research/work-items/RE-008-node115-part-consensus-02-proof/cases.tsv"
    );
    for row in rows.lines() {
        let (args, expected) = row.rsplit_once('\t').unwrap();
        let fields: Vec<u64> = args
            .split_whitespace()
            .map(|x| x.parse().unwrap())
            .collect();
        let [tag, remaining, ok, selected, root, left, right] = fields[..] else {
            panic!("invalid row {row}")
        };
        let nodes = [root, left, right]
            .into_iter()
            .enumerate()
            .map(|(i, weight)| Node {
                parent: (i != 0).then_some(0),
                parent_edge: usize::from(i == 2),
                keys: vec![[[2, 1, 3][i]; 20]],
                values: vec![weight],
                children: if i == 0 { vec![1, 2] } else { vec![] },
            })
            .collect::<Vec<_>>();
        let state = State {
            words: [tag, 0, 1, 1, 0x111, 0x222, 0x333, 0x444, remaining],
        };
        let result = tree_weight_decision(&nodes, &state, (ok == 1).then_some(selected));
        let observed = match result {
            Ok(true) => "true",
            Ok(false) => "false",
            Err(FoldBoundary::MissingParent) => "PARENT",
            Err(FoldBoundary::InvalidTag) => "TAG",
            Err(FoldBoundary::SeparateDequePath) => "DEQUE",
        };
        assert_eq!(observed, expected, "{args}");
    }
}
