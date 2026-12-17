//! Differential tests replaying live `#115` machine-code emulation vectors for
//! `0x421dc00` (`event_context_id`) from
//! `research/work-items/RE-010-node115-l1-shared-behavior-emulation/vectors.tsv`.

use std::path::PathBuf;

use node115_event_context_id::event_context;

fn decode_hex_32(hex: &str) -> [u8; 32] {
    assert_eq!(hex.len(), 64);
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

#[test]
fn emulated_event_context_id_matches_node115() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let path = manifest_dir
        .join("../../research/work-items/RE-010-node115-l1-shared-behavior-emulation/vectors.tsv");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    let mut count = 0usize;
    for line in text.lines().skip(1).filter(|l| !l.is_empty()) {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts[0] != "event_context_id" {
            continue;
        }
        assert_eq!(parts[2], "ok");
        let inp: Vec<u64> = parts[1].split(':').map(|s| s.parse().unwrap()).collect();
        let got = event_context(inp[0] as u8, inp[1], inp[2], inp[3]);
        let want = decode_hex_32(parts[3]);
        assert_eq!(got, want, "mismatch on {} ({})", parts[4], parts[1]);
        count += 1;
    }
    assert_eq!(count, 20);
}
