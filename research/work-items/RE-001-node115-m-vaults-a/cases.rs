// SPDX-License-Identifier: MIT
use super::*;
use std::mem::{offset_of, size_of};
#[test]
fn layout() {
    assert_eq!(
        [
            offset_of!(Vault, name),
            offset_of!(Vault, description),
            offset_of!(Vault, commission),
            offset_of!(Vault, lockup),
            offset_of!(Vault, address),
            offset_of!(Vault, b5),
            offset_of!(Vault, b6),
            offset_of!(Vault, b7)
        ],
        [32, 56, 112, 120, 140, 181, 182, 183]
    );
    assert_eq!(
        [
            offset_of!(Action, lockup),
            offset_of!(Action, name),
            offset_of!(Action, description),
            offset_of!(Action, address),
            offset_of!(Action, convert),
            offset_of!(Action, b7)
        ],
        [16, 32, 56, 80, 100, 103]
    );
    assert_eq!(
        [
            size_of::<Outcome>(),
            size_of::<Iter<u32, [u64; 4]>>(),
            size_of::<(u32, [i64; 3])>(),
            size_of::<(u32, [u64; 4])>()
        ],
        [112, 72, 32, 40]
    );
}
fn map<V>(tree: bool, data: impl Iterator<Item = V>) -> L1Map<u32, V> {
    let pairs = (0u32..).zip(data);
    if tree {
        L1Map::Large(pairs.collect())
    } else {
        let mut input: Vec<_> = pairs.collect();
        if input.len() > 1 {
            input.rotate_left(1)
        }
        let mut q = std::collections::VecDeque::from(input);
        if q.len() > 1 {
            // Move the first logical row to the last physical slot.
            let x = q.pop_back().unwrap();
            q.push_front(x);
            assert!(!q.as_slices().1.is_empty());
        }
        L1Map::Small(q)
    }
}
fn hex(s: &str) -> u64 {
    u64::from_str_radix(&s[2..], 16).unwrap()
}
fn addr(s: &str) -> Address {
    std::array::from_fn(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
}
#[test]
fn differential() {
    let mut count = 0;
    for line in include_str!("../../../src/vaults/tests/vault_modify_115.tsv")
        .lines()
        .skip(1)
    {
        let c: Vec<_> = line.split('\t').collect();
        let val = |i: usize| c[i].parse::<u64>().unwrap();
        let opt = |i: usize| (c[i] != "-").then(|| val(i));
        let flag = |i| opt(i).map(|x| x == 1);
        let text = |i| opt(i).map(|x| "x".repeat(x as usize));
        for tree in [false, true] {
            let mut v = Vault {
                relation: Relation::empty(val(1)),
                name: text(2).unwrap(),
                description: text(3).unwrap(),
                gap: [0; 32],
                commission: f64::from_bits(hex(c[4])),
                lockup: f64::from_bits(hex(c[5])),
                reserved: [0; 12],
                address: addr(c[6]),
                tail: [0; 21],
                b5: val(7) == 1,
                b6: val(8) == 1,
                b7: val(9) == 1,
            };
            let a = Action {
                address: addr(c[10]),
                convert: val(11) == 1,
                name: text(12),
                description: text(13),
                lockup: opt(14),
                commission: opt(15),
                b5: flag(16),
                b6: flag(17),
                b7: flag(18),
            };
            let house = House {
                prefix: [0; 96],
                users: [0; 232],
                marks: val(19),
            };
            let perps = map(
                tree,
                c[20]
                    .split(',')
                    .filter(|x| *x != "-")
                    .map(|x| [x.parse().unwrap(), 11, 22]),
            );
            let spots = map(
                tree,
                c[21].split(',').filter(|x| *x != "-").map(|x| {
                    let (t, h) = x.split_once(':').unwrap();
                    [11, h.parse().unwrap(), 22, t.parse().unwrap()]
                }),
            );
            let outcome = modify(
                &mut v,
                a,
                Context {
                    house: &house,
                    perps: &perps,
                    spots: &spots,
                },
            );
            use Outcome::*;
            let got = match outcome {
                Short => (3, None),
                Long => (4, None),
                Brief => (5, None),
                Success => (418, None),
                Number(n) => (340, Some(n)),
                Text(_, _, n) => (344, Some(n as u64)),
                Other(_) => unreachable!(),
            };
            assert_eq!(got, (hex(c[22]), opt(23)), "{}", c[0]);
            let state = format!(
                "0x{:016x}:{}:{}:{}",
                v.lockup.to_bits(),
                v.b5 as u8,
                v.b6 as u8,
                v.b7 as u8
            );
            assert_eq!(
                (
                    v.relation.kind,
                    v.name.len() as u64,
                    v.description.len() as u64,
                    v.commission.to_bits(),
                    state.as_str()
                ),
                (val(24), val(25), val(26), hex(c[27]), c[28]),
                "{}",
                c[0]
            );
            count += 1;
        }
    }
    assert_eq!(count, 296);
    println!("148 target rows x deque/tree = {count}");
}
