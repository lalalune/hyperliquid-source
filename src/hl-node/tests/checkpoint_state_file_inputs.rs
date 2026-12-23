use hl_node::checkpoint_root::{Node115RootError, Node115RootReport, RootInputSource};
use node115_abci::state::state_file::read_state_file;
use std::path::Path;

const FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../research/work-items/RE-012-i11358-pair23-A-named-inputs/named.rmp"
);

#[test]
fn named_inputs_retain_unknown_slots_and_refuse_to_reduce() {
    let bytes = std::fs::read(FILE).unwrap();
    let state = read_state_file(&bytes).unwrap();
    let report = Node115RootReport::from_state_file(&state).unwrap();
    assert_eq!(report.source(), RootInputSource::NamedStateFile);
    assert_eq!(report.height(), 30);
    assert_eq!(report.missing_locus_children().count(), 10);
    assert_eq!(report.missing_slots().count(), 27);
    assert!(report.to_string().contains("named MessagePack state file"));
    let Err(Node115RootError::MissingSlots(missing)) = report.compute_state_root() else {
        panic!("incomplete checkpoint must never be reduced");
    };
    assert_eq!(missing.len(), 27);
    assert_eq!(missing[0].field, "locus");
}

#[test]
fn framing_reports_only_decoded_root_inputs() {
    let text = hl_node::abci_state_file::frame(Path::new(FILE)).unwrap();
    assert!(
        text.contains("root_inputs=32/59 locus_inputs=6/16 checkpoint_height=30"),
        "{text}"
    );
    assert!(!text.contains("abci_root="));
}
