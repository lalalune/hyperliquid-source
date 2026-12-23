use node115_spot_price_band::packed::*;

fn node(keys: &[u64], edges: &[u64]) -> Vec<u8> {
    let mut data = vec![0; 104 + edges.len() * 8];
    data[98..100].copy_from_slice(&(keys.len() as u16).to_le_bytes());
    for (slots, values) in [(8, keys), (104, edges)] {
        for (i, k) in values.iter().enumerate() {
            let start = slots + i * 8;
            data[start..start + 8].copy_from_slice(&k.to_le_bytes());
        }
    }
    data
}

#[test]
fn rightmost_unsigned_and_corruption() {
    let keys: Vec<_> = (1..=11).collect();
    let mut edges = [0; 12];
    edges[11] = 2;
    let mut root = node(&keys, &edges);
    let leaf = node(&[1 << 63, u64::MAX], &[]);
    let find = |bytes: &[u8], key| {
        Exclusions::Tree {
            root: 1,
            height: 1,
            nodes: &[(1, bytes), (2, &leaf)],
        }
        .contains(key)
    };
    assert_eq!(find(&root, u64::MAX), Ok(true));
    assert_eq!(find(&root, 1 << 63), Ok(true));
    assert_eq!(find(&root, 12), Ok(false));
    assert_eq!(find(&root, 11), Ok(true));
    assert_eq!(find(&root, 0), Err(Error::InvalidTree));
    assert_eq!(find(&root[..199], 12), Err(Error::InvalidTree));
    assert_eq!(find(&root[..99], 1), Err(Error::InvalidTree));
    root[98] = 12;
    assert_eq!(find(&root, 1), Err(Error::InvalidTree));
    assert_eq!(
        Exclusions::Tree {
            root: 0,
            height: u64::MAX,
            nodes: &[]
        }
        .contains(1),
        Ok(false)
    );
}
