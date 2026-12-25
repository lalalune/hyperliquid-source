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

#[path = "../paired.rs"]
mod paired;

#[test]
fn paired_call_selection() {
    use paired::paired_event_context;

    // Compare selected calls with the existing #115 callee vectors.
    let mut count = 0;
    for row in include_str!(
        "../../../research/work-items/RE-010-node115-l1-shared-behavior-emulation/vectors.tsv"
    )
    .lines()
    .filter(|row| row.starts_with("event_context_id\t"))
    {
        let fields: Vec<_> = row.split('\t').collect();
        let args: Vec<u64> = fields[1].split(':').map(|s| s.parse().unwrap()).collect();
        let call = |index, base, tag, extra| {
            paired_event_context(index, base, tag, args[0] as u8, args[1], args[2], extra)
        };
        let expected = Some(decode_hex_32(fields[3]));
        let high = 1u64 << 63;
        // Bit 63 clear masks even a nonzero sum. Setting it enables wrapping.
        assert_eq!(call(high - 1, 2, 1, args[3]), expected);
        assert_eq!(call(high, high - 1, 1, args[3]), expected);
        if args[3] == 0 {
            assert_eq!(call(high, high, 1, u64::MAX), expected);
        }
        for tag in [0, 0x101, u32::MAX] {
            assert_eq!(call(u64::MAX, 0, tag, 7), Some([0; 32]));
            assert_eq!(call(u64::MAX, 1, tag, 7), Some([0; 32]));
            assert_eq!(call(u64::MAX, 2, tag, 7), None);
        }
        assert_eq!(call(high, high + 1, 1, args[3]), None);
        assert_eq!(call(high, high - 2, 1, args[3]), None);
        count += 1;
    }
    assert_eq!(count, 20);
}

#[test]
fn record_to_join_115() {
    use paired::{record_context, PairedState};
    let high = 1u64 << 63;
    let mut count = 0;
    for row in include_str!(
        "../../../research/work-items/RE-010-node115-l1-shared-behavior-emulation/vectors.tsv"
    )
    .lines()
    .filter(|row| row.starts_with("event_context_id\t"))
    {
        let fields: Vec<_> = row.split('\t').collect();
        let args: Vec<u64> = fields[1].split(':').map(|s| s.parse().unwrap()).collect();
        let id = decode_hex_32(fields[3]);
        let mut record = [0xab; 0x60];
        let mut state = [0xcd; 0x170b];
        state[8..16].copy_from_slice(&args[2].to_le_bytes());
        state[0x28..0x30].copy_from_slice(&args[1].to_le_bytes());
        for mode in [0xb9a, 0x170a] {
            state[0xb9a] = 0xcd;
            state[mode] = args[0] as u8;
            for tag in [1u32, 0, 257, u32::MAX] {
                state[..4].copy_from_slice(&tag.to_le_bytes());
                let view = if mode == 0xb9a {
                    PairedState::ModeB9a(state[..=mode].try_into().unwrap())
                } else {
                    PairedState::Mode170a(&state)
                };
                for kind in [0, 1, high - 1, high, high + 1, u64::MAX] {
                    record[..8].copy_from_slice(&kind.to_le_bytes());
                    record[0x58..].copy_from_slice(&args[3].to_le_bytes());
                    let expected = if kind > high {
                        (true, None)
                    } else if tag != 1 {
                        (kind == high, Some([0; 32]))
                    } else if kind == high {
                        record[0x58..].fill(0xff);
                        // Use the prior local selector model for nonzero-c rows.
                        let zero = paired::paired_event_context(
                            high,
                            high,
                            tag,
                            args[0] as u8,
                            args[1],
                            args[2],
                            u64::MAX,
                        );
                        if args[3] == 0 {
                            assert_eq!(zero, Some(id));
                        }
                        (true, zero)
                    } else {
                        (false, Some(id))
                    };
                    assert_eq!(record_context(&record, view), expected);
                    count += 1;
                }
            }
        }
    }
    assert_eq!(count, 960);
}
