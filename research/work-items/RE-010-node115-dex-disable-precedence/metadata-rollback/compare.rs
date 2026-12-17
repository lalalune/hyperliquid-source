use dex_registry::registry::{asset::*, Pdi};
use std::io::{self, Write};
fn main() {
    let mut out = io::BufWriter::new(io::stdout().lock());
    let prior = AssetRecord {
        name: b"ABC".to_vec(),
        key: 0,
        flag: 0,
        decimals: 3,
    };
    for (n, pdi) in [
        (0, 0),
        (1, 1),
        (2, usize::MAX),
        (9999, 3),
        (10000, 4),
        (1616, usize::MAX / 10000),
    ] {
        let mut meta = AssetMetadata {
            pdi: Pdi(pdi),
            records: vec![prior.clone(); n],
        };
        let rounds = if n <= 2 { 65536 } else { 256 };
        for i in 0..rounds {
            let (name, key, d, member, length, parse_fail, mode) = if i < 256 {
                (
                    [b"ABC".to_vec(), b"abc".to_vec(), vec![1; 100], vec![1; 101]][i % 4].clone(),
                    [49, 50, 51, u32::MAX][i / 4 % 4],
                    if i & 16 == 0 { 6 } else { 7 },
                    i & 32 != 0,
                    if i & 64 == 0 { 100 } else { 101 },
                    false,
                    i / 128,
                )
            } else {
                (
                    b"abc".to_vec(),
                    50,
                    (i % 8) as u8,
                    true,
                    0,
                    i % 11 == 0,
                    i / 8 % 3,
                )
            };
            let trace = std::cell::Cell::new(0);
            let record = AssetRecord {
                name,
                key,
                flag: 0xab,
                decimals: d,
            };
            let result = meta.register(
                record.clone(),
                &vec![0; length],
                |k| {
                    assert_eq!(k, key);
                    trace.set(1);
                    member
                },
                |_| {
                    trace.set(trace.get() | 2);
                    if parse_fail {
                        Err([0x99; 112])
                    } else {
                        Ok([0xa5; 16])
                    }
                },
                |ctx, m, s| {
                    assert_eq!((ctx, m), ([0xa5; 16], 2));
                    trace.set(trace.get() | 4 | ((s as usize) << 4));
                    [Some(u64::MAX), Some(0), None][mode]
                },
            );
            let (tag, id) = match result {
                Ok([id, v]) => {
                    assert_eq!(v, u64::MAX);
                    assert_eq!(meta.records.last(), Some(&record));
                    (0x1a2, id)
                }
                Err(e) => (
                    e.tag(|bytes| {
                        assert_eq!(*bytes, [0x99; 112]);
                        0x9999
                    }),
                    0,
                ),
            };
            writeln!(
                out,
                "{n} {pdi} {} {} {key} {d} {} {length} {} {mode} {tag} {id} {} {}",
                record.name.len(),
                (record.name == prior.name) as u8,
                member as u8,
                parse_fail as u8,
                trace.get(),
                meta.records.len()
            )
            .unwrap();
            meta.records.truncate(n);
            if n > 0 {
                assert_eq!(meta.records.last(), Some(&prior));
            }
        }
    }
}
