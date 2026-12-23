//! Build directly against the real hl-node framing module and the locked ABCI rlib.
//! No listener, networking or database is involved.
use std::path::Path;

fn main() {
    let text = abci_state_file::frame(Path::new(&std::env::args().nth(1).unwrap())).unwrap();
    println!("{text}");
    assert!(text.contains("root_inputs=32/59 locus_inputs=6/16 checkpoint_height=30"));
    assert!(!text.contains("abci_root="));
}
