// Packet-only model of the context-producing branch, before later validation.
use node115_event_context_id::event_context;

fn proposal_context(state: &[u8], offset: usize) -> Option<[u8; 32]> {
    let mode = state[offset];
    if mode == 3 {
        return None;
    }
    let tag = u32::from_le_bytes(state[..4].try_into().unwrap());
    let word = |i: usize| u64::from_le_bytes(state[i..i + 8].try_into().unwrap());
    Some(if tag == 1 {
        event_context(mode, word(0x28), word(8), 0)
    } else {
        [0; 32]
    })
}

fn main() {
    let cases = std::fs::read_to_string("src/node115-event-context-id/tests/cases.tsv").unwrap();
    let vectors = std::fs::read_to_string(
        "research/work-items/RE-010-node115-l1-shared-behavior-emulation/vectors.tsv",
    )
    .unwrap();
    for offset in [0xb9a, 0x170a] {
        let mut state = [3u8; 0x170b]; // Other layout's mode remains a bypass sentinel.
        state[..4].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(proposal_context(&state, offset), None);
        let mut check = |mode, a: u64, b: u64, want: &str| {
            state[offset] = mode;
            state[8..16].copy_from_slice(&b.to_le_bytes());
            state[0x28..0x30].copy_from_slice(&a.to_le_bytes());
            let got = proposal_context(&state, offset).unwrap();
            let hex: String = got.iter().map(|v| format!("{v:02x}")).collect();
            assert_eq!(hex, want);
        };
        let mut counts = [0; 3];
        for row in cases.lines().skip(1) {
            let f: Vec<_> = row.split('\t').collect();
            let mode = f[2].parse().unwrap();
            if mode == 3 || f[5] != "0" {
                continue;
            }
            let word = |i: usize| u64::from_str_radix(f[i], 16).unwrap();
            check(mode, word(3), word(4), f[9]);
            counts[["arith", "abi", "msgpack"]
                .iter()
                .position(|s| *s == f[6])
                .unwrap()] += 1;
        }
        let mut replayed = 0;
        for row in vectors
            .lines()
            .filter(|l| l.starts_with("event_context_id\t"))
        {
            let f: Vec<_> = row.split('\t').collect();
            let v: Vec<u64> = f[1].split(':').map(|s| s.parse().unwrap()).collect();
            if v[0] != 3 && v[3] == 0 && f[2] == "ok" {
                check(v[0].try_into().unwrap(), v[1], v[2], f[3]);
                replayed += 1;
            }
        }
        assert_eq!(counts, [110, 14, 44]);
        assert_eq!(replayed, 4);
        state[offset] = 2;
        state[..4].copy_from_slice(&257u32.to_le_bytes());
        assert_eq!(proposal_context(&state, offset), Some([0; 32]));
        state[offset] = 3;
        assert_eq!(proposal_context(&state, offset), None);
        println!("mode=+{offset:#x} arith/abi/msgpack={counts:?} prior_vectors={replayed} bypass/tag checks passed");
    }
}
