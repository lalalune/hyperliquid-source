use referral::{
    index::{code, registration_reply},
    volume::Allocations,
};
fn put(buf: &mut [u8], pos: usize, v: usize) {
    buf[pos..pos + 8].copy_from_slice(&v.to_le_bytes());
}
fn main() {
    let keys = ["", "A", "a", "a\0", "a\0b", "aa", "b", "z", "é", "汉", "🙂"];
    let mut reward = [0; 192];
    reward[160] = 1;
    reward[168] = 3;
    reward[184] = 1;
    let address = [42; 104];
    for head in 0..13 {
        for n in 0..=keys.len() {
            let mut rows = [255; 48 * 13];
            let mut state = [0; 0x138];
            put(&mut state, 0xf8, 1);
            put(&mut state, 0x100, 1);
            put(&mut state, 0x110, 1);
            put(&mut state, 0x118, 13);
            put(&mut state, 0x120, 2);
            put(&mut state, 0x128, head);
            put(&mut state, 0x130, n);
            let mut m = Allocations::from([(1, address.as_slice())]);
            for (i, key) in keys[..n].iter().enumerate() {
                let p = 48 * ((head + i) % 13);
                put(&mut rows, p, key.len());
                put(&mut rows, p + 8, 100 + i);
                put(&mut rows, p + 16, key.len());
                if !key.is_empty() {
                    m.insert(100 + i as u64, key.as_bytes());
                }
            }
            m.insert(2, &rows);
            for q in keys.into_iter().chain(["\0", "a\0a", "éa", "🦀"]) {
                println!("{:?}", code(&state[0x118..], &m, q).unwrap());
                for v in [999999, 1000000] {
                    let mut row = [0; 56];
                    put(&mut row, 8, v);
                    let mut memory = m.clone();
                    memory.insert(3, &row);
                    for u in [41, 42] {
                        let reply = registration_reply(&state, &[u; 20], q, Some(&reward), &memory)
                            .unwrap();
                        println!("{} {}", reply.tag, reply.error.unwrap_or(0));
                    }
                }
            }
        }
    }
}
