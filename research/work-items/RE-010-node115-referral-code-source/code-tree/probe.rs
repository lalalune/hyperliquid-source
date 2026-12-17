use referral::{
    index::{lookup_code, registration_reply},
    volume::Allocations,
};
fn put(b: &mut [u8], off: usize, v: usize) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes())
}
fn main() {
    let keys: Vec<_> = (0..48)
        .flat_map(|i| ["", "\0", "é", "🙂"].map(move |tail| format!("{i:02}{tail}")))
        .collect();
    let mut reward = [0; 192];
    reward[160] = 1;
    reward[168] = 99;
    reward[184] = 1;
    let mut row = [0; 56];
    put(&mut row, 8, 1000000);
    let address = [42; 104];
    for (tree, b, w, extra) in (1..=11)
        .flat_map(|b| (5..=11).map(move |w| (true, b, w, 0)))
        .chain([(true, 3, 7, 1)])
        .chain([63, 64].map(|n| (false, 0, n, 0)))
    {
        let n = b + (b + 1) * w + extra;
        let mut state = [0; 0x138];
        put(&mut state, 0xf8, 1);
        put(&mut state, 0x100, 98);
        put(&mut state, 0x110, 1);
        put(&mut state, 0x118, if tree { 1 << 63 } else { n });
        put(&mut state, 0x120, 1);
        put(&mut state, 0x128, tree as usize);
        put(&mut state, 0x130, n);
        let mut root = vec![0; if tree { 0x250 } else { 48 * n }];
        let mut leaves = vec![vec![0; 0x1f0]; b + 1];
        let mut m = Allocations::from([(98, address.as_slice()), (99, row.as_slice())]);
        if tree {
            root[0x1ee] = b as u8;
        }
        for (i, key) in keys[..n].iter().enumerate() {
            let child = i / (w + 1);
            let j = i % (w + 1);
            let slot = if !tree {
                &mut root[48 * i..]
            } else if j == w && child < b {
                &mut root[8 + 24 * child..]
            } else {
                &mut leaves[child][8 + 24 * j..]
            };
            put(slot, 0, key.len());
            put(slot, 8, 100 + i);
            put(slot, 16, key.len());
            m.insert(100 + i as u64, key.as_bytes());
        }
        if tree {
            for (i, leaf) in leaves.iter_mut().enumerate() {
                put(&mut root, 0x1f0 + 8 * i, i + 2);
                leaf[0x1ee] = (w + if i == b { extra } else { 0 }) as u8;
                m.insert(i as u64 + 2, leaf);
            }
        }
        m.insert(1, &root);
        for q in keys[..=n]
            .iter()
            .map(String::as_str)
            .chain(["", "漢"])
            .map(String::from)
            .chain((0..=n / 4).map(|i| format!("{i:02}\0a")))
        {
            let result = lookup_code(&state[0x118..], &m, &q).unwrap();
            print!("{:?} {}", result.representation, result.occupied);
            for (user, r) in [
                (42, None),
                (42, Some(reward.as_slice())),
                (41, Some(reward.as_slice())),
            ] {
                let v = registration_reply(&state, &[user; 20], &q, r, &m).unwrap();
                print!(" {} {}", v.tag, v.error.unwrap_or(0));
            }
            println!();
        }
    }
}
