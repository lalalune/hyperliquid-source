// Build node images using offsets supplied by the ELF verifier.
use projection::{TokenBalance, tree::lookup};

fn put(node: &mut [u8], pos: usize, value: u64) {
    node[pos..pos + 8].copy_from_slice(&value.to_le_bytes());
}

fn main() {
    let args: Vec<usize> = std::env::args()
        .skip(1)
        .map(|s| s.parse().unwrap())
        .collect();
    let [count, key, value, stride, held, edge] = args[..] else {
        panic!()
    };
    let mut root = [0xa5; 512];
    root[count..count + 2].copy_from_slice(&11u16.to_le_bytes());
    let keys = [1u64, 4, 7, 10, 13, 16, 19, 22, 25, 1 << 63, u64::MAX - 1];
    for (i, k) in keys.iter().enumerate() {
        put(&mut root, key + i * 8, *k);
        put(&mut root, value + i * stride, 100 + i as u64);
        put(&mut root, value + i * stride + held, 50 + i as u64);
    }
    for i in 0..=11 {
        put(&mut root, edge + i * 8, 10 + i as u64);
    }
    for (i, k) in keys.iter().enumerate() {
        let hit = lookup(1, 1, *k, |id| {
            assert_eq!(id, 1);
            Some(&root)
        });
        assert_eq!(
            hit,
            Ok(Some(TokenBalance {
                total: 100 + i as u64,
                held: 50 + i as u64
            }))
        );
    }
    let empty = [0u8; 512];
    for (i, k) in std::iter::once(0).chain(keys.map(|k| k + 1)).enumerate() {
        let mut seen = Vec::new();
        assert_eq!(
            lookup(1, 1, k, |id| {
                seen.push(id);
                Some(if id == 1 { &root } else { &empty })
            }),
            Ok(None)
        );
        assert_eq!(seen, [1, 10 + i as u64]);
        assert_eq!(
            lookup(1, 0, k, |id| {
                assert_eq!(id, 1);
                Some(&root)
            }),
            Ok(None)
        );
    }
    println!("Rust OK 11 internal hits, 12 child routes, 12 leaf misses");
}
