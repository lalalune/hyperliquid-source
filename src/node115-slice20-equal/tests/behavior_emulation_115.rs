//! Differential tests replaying live `#115` machine-code emulation vectors for
//! `0x5436860` (`slice20_equal`) from
//! `research/work-items/RE-010-node115-l1-shared-behavior-emulation/vectors.tsv`.

use std::path::PathBuf;

use node115_slice20_equal::records_equal;

fn decode_records(hex: &str, count: usize) -> Vec<[u8; 20]> {
    assert_eq!(hex.len(), count * 40);
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let mut rec = [0u8; 20];
        for (j, slot) in rec.iter_mut().enumerate() {
            let off = (i * 20 + j) * 2;
            *slot = u8::from_str_radix(&hex[off..off + 2], 16).unwrap();
        }
        out.push(rec);
    }
    out
}

#[test]
fn emulated_slice20_equal_matches_node115() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let path = manifest_dir
        .join("../../research/work-items/RE-010-node115-l1-shared-behavior-emulation/vectors.tsv");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    let mut count = 0usize;
    for line in text.lines().skip(1).filter(|l| !l.is_empty()) {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts[0] != "slice20_equal" {
            continue;
        }
        assert_eq!(parts[2], "ok");
        let inp: Vec<&str> = parts[1].split(':').collect();
        let na: usize = inp[0].parse().unwrap();
        let nb: usize = inp[1].parse().unwrap();
        let a = decode_records(inp[2], na);
        let b = decode_records(inp[3], nb);
        let want = parts[3] == "1";
        assert_eq!(records_equal(&a, &b), want, "mismatch on {}", parts[4]);
        count += 1;
    }
    assert_eq!(count, 33);
}
