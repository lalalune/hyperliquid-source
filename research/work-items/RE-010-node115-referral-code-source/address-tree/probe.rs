use referral::{
    index::{lookup_referrer, registration_reply},
    volume::Allocations,
};
fn put(b: &mut [u8], i: usize, v: usize) {
    b[i..i + 8].copy_from_slice(&v.to_le_bytes())
}
fn key(i: usize) -> [u8; 20] {
    let mut k = [0x88; 20];
    k[18..].copy_from_slice(&(i as u16).to_be_bytes());
    k
}
fn main() {
    let mut reward = [0; 192];
    reward[160] = 1;
    reward[168] = 99;
    reward[184] = 1;
    let mut row = [0; 56];
    put(&mut row, 8, 1000000);
    for (tree, branches, width) in (1..=11)
        .flat_map(|b| (5..=11).map(move |w| (true, b, w)))
        .chain([31, 32, 63, 64, 65].map(|n| (false, 0, n)))
    {
        let n = branches + (branches + 1) * width;
        let mut state = [0; 0x138];
        put(&mut state, 0xf8, if tree { 1 << 63 } else { n });
        put(&mut state, 0x100, 1);
        put(&mut state, 0x108, tree as usize);
        put(&mut state, 0x110, n);
        let mut root = vec![0; 0x458 + 96 + 104 * n];
        let mut leaves = vec![vec![0; 0x458]; branches + 1];
        root[0x456] = branches as u8;
        for (b, leaf) in leaves.iter_mut().enumerate() {
            put(&mut root, 0x458 + 8 * b, b + 2);
            leaf[0x456] = width as u8;
            for j in 0..=width {
                let idx = b * (width + 1) + j;
                if idx == n {
                    break;
                }
                let k = key(2 * idx + 1);
                if !tree {
                    root[idx * 104..][..20].copy_from_slice(&k)
                } else if j == width {
                    root[0x378 + 20 * b..][..20].copy_from_slice(&k)
                } else {
                    leaf[0x378 + 20 * j..][..20].copy_from_slice(&k)
                }
            }
        }
        let mut memory = Allocations::from([(1, root.as_slice()), (99, row.as_slice())]);
        for (i, l) in leaves.iter().enumerate() {
            memory.insert(i as u64 + 2, l);
        }
        for q in 0..=2 * n {
            let result = lookup_referrer(&state[0xf8..], &memory, &key(q)).unwrap();
            let reply = registration_reply(&state, &key(q), "x", Some(&reward), &memory).unwrap();
            println!(
                "{:?} {} {} {}",
                result.representation,
                result.occupied,
                reply.tag,
                reply.error.unwrap_or(0)
            );
        }
    }
}
