//! Exercise the integrated command's file entry without opening RocksDB or sockets.
#[path = "../../../src/hl-node/src/abci_state_file.rs"]
mod abci_state_file;

use std::fs;

#[test]
fn file_diagnostics_follow_the_innermost_incomplete_record() {
    let dir = std::env::temp_dir().join(format!("state-excess-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let file = dir.join("abci_state.RmP");
    let mut bytes = vec![0x92, 0xdc, 0, 60, 0xdc, 0, 17];
    bytes.extend(0..16);
    bytes.extend(1..59);
    bytes.push(0xc1);
    for (slot, exact, code) in [
        (6, 16, "1000000004"),
        (3, 59, "3b00000004"),
        (0, 0x91, "100000004"),
    ] {
        fs::write(&file, &bytes).unwrap();
        let err = abci_state_file::frame(&file).unwrap_err();
        assert!(
            err.ends_with(&format!("decoder error [{code}, 0, 0, 0]")),
            "{err}"
        );
        assert_eq!(fs::read(&file).unwrap(), bytes);
        bytes[slot] = exact;
    }
    fs::write(&file, &bytes).unwrap();
    let summary = abci_state_file::frame(&file).unwrap();
    assert!(summary.contains("exchange=array fields=58/58 locus=array fields=16/16"));
    assert!(summary.contains("trailing=1"));
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    fs::remove_file(file).unwrap();
    fs::remove_dir(dir).unwrap();
}
