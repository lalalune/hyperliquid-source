use referral::{
    index::{
        insert::{occupied::modify, ModifyOutcome::*},
        vacant::Copies,
    },
    volume::SnapshotError,
    Status::*,
};
use std::collections::BTreeMap;
fn user(i: usize) -> [u8; 20] {
    let mut a = [7; 20];
    a[19] = i as u8;
    a
}
fn name(i: usize) -> String {
    if i == 0 {
        String::new()
    } else {
        format!("k{i:02}")
    }
}
fn main() {
    for n in 1..=64 {
        let mut h = [0u8; 312];
        let mut m = BTreeMap::new();
        for i in 0..n {
            let copies = Copies {
                key: 1000 + 256 * i as u64,
                value: 1128 + 256 * i as u64,
            };
            assert_eq!(
                modify(
                    &mut h,
                    user(i),
                    &name(i),
                    5,
                    &mut m,
                    copies,
                    [Some(16), Some(24)]
                ),
                Ok(Complete(Accepted))
            );
        }
        for row in m.get_mut(&16).unwrap().chunks_exact_mut(104) {
            row[48..96].fill(0xab)
        }
        for i in 0..n {
            let mut state = h;
            let mut mem = m.clone();
            let ids = Copies {
                key: 30000,
                value: 30200,
            };
            let q = u64::MAX - i as u64;
            if n > 1 {
                assert_eq!(
                    modify(
                        &mut state,
                        user(i),
                        &name((i + 1) % n),
                        q,
                        &mut mem,
                        ids,
                        [None; 2]
                    ),
                    Ok(Complete(CodeTaken))
                );
                assert!(state == h && mem == m);
            }
            assert_eq!(
                modify(
                    &mut state,
                    user(i),
                    "bad",
                    q,
                    &mut mem,
                    Copies {
                        key: 16,
                        value: 30500
                    },
                    [None; 2]
                ),
                Err(SnapshotError::InvalidLayout)
            );
            assert!(state == h && mem == m);
            let code = match i % 4 {
                0 => name(i),
                1 => "é".repeat(50),
                2 => "a".into(),
                _ => format!("k{:02}a", i / 2),
            };
            assert_eq!(
                modify(&mut state, user(i), &code, q, &mut mem, ids, [None; 2]),
                Ok(Complete(Accepted))
            );
            let mut out = state[248..].to_vec();
            for (id, stride, at) in [(16, 104, 264), (24, 48, 296)] {
                let head = state[at] as usize;
                for j in 0..n {
                    let k = (head + j) % (mem[&id].len() / stride) * stride;
                    out.extend(&mem[&id][k..k + stride]);
                }
            }
            for (id, v) in mem.range(25..) {
                out.extend(id.to_le_bytes());
                out.extend(v);
            }
            for x in out {
                print!("{x:02x}")
            }
            println!();
        }
    }
}
