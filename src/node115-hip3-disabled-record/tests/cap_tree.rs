use node115_hip3_disabled_record::{Mode, write_asset_caps, write_resolved_asset_caps};

fn put(dst: &mut [u8], at: usize, n: u64) {
    dst[at..at + 8].copy_from_slice(&n.to_le_bytes());
}

fn header(count: u64, height: u64) -> [u8; 80] {
    let mut h = [0; 80];
    for (i, v) in [1 << 63, 1, height, count].into_iter().enumerate() {
        put(&mut h, 48 + i * 8, v);
    }
    h
}

#[test]
fn split_columns_and_corruptions() {
    let mut h = header(2, 0);
    let mut leaf = [0; 188];
    leaf[186] = 2;
    put(&mut leaf, 8, 127);
    put(&mut leaf, 16, 256);
    put(&mut leaf, 96, 128);
    put(&mut leaf, 104, u64::MAX);
    let encode = |h: &[u8], node: &[u8]| {
        let mut out = vec![];
        write_resolved_asset_caps(
            h,
            &[],
            Mode::Array,
            |id| (id == 1).then_some(node),
            |s| out.extend_from_slice(s),
        )?;
        Some(out)
    };
    assert!(write_asset_caps(&h, &[], Mode::Array, |_| panic!()).is_none());
    assert_eq!(
        encode(&h, &leaf).unwrap(),
        [
            0x92, 0x92, 127, 0xcc, 128, 0x92, 0xcd, 1, 0, 0xcf, 255, 255, 255, 255, 255, 255, 255,
            255
        ]
    );
    for (count, height) in [(1, 0), (3, 0), (1 << 32, 0), (2, 1), (2, 32)] {
        assert!(encode(&header(count, height), &leaf).is_none());
    }
    for n in 0..188 {
        assert!(encode(&h, &leaf[..n]).is_none());
    }
    for (i, x) in [(0, 1), (186, 12), (187, 1)] {
        let mut bad = leaf;
        bad[i] = x;
        assert!(encode(&h, &bad).is_none());
    }
    put(&mut h, 56, 0);
    assert_eq!(encode(&h, &[]), Some(vec![0x90]));
}

#[test]
fn internal_pairs_between_children() {
    for n in 1..=11 {
        for m in 5..=11 {
            let count = n + (n + 1) * m;
            let mut nodes = vec![[0u8; 288]; n + 2];
            nodes[0][186] = n as u8;
            let mut ring = vec![0; count * 16];
            for j in 0..=n {
                put(&mut nodes[0], 192 + 8 * j, j as u64 + 2);
                put(&mut nodes[j + 1], 0, 1);
                nodes[j + 1][184] = j as u8;
                nodes[j + 1][186] = m as u8;
            }
            for k in 0..count {
                let i = k % (m + 1);
                let j = k / (m + 1);
                let (node, index) = if i == m { (0, j) } else { (j + 1, i) };
                let cap = u64::MAX - k as u64;
                put(&mut nodes[node], 8 + 8 * index, k as u64);
                put(&mut nodes[node], 96 + 8 * index, cap);
                let pos = (k + 3) % count;
                put(&mut ring, pos * 16, k as u64);
                put(&mut ring, pos * 16 + 8, cap);
            }
            let h = header(count as u64, 1);
            let mut r = header(count as u64, 3);
            put(&mut r, 48, count as u64);
            for mode in [Mode::Map, Mode::Array] {
                let mut tree = vec![];
                let mut flat = vec![];
                write_resolved_asset_caps(
                    &h,
                    &[],
                    mode,
                    |id| Some(&nodes[id as usize - 1]),
                    |s| tree.extend_from_slice(s),
                )
                .unwrap();
                write_resolved_asset_caps(
                    &r,
                    &ring,
                    mode,
                    |_| panic!(),
                    |s| flat.extend_from_slice(s),
                )
                .unwrap();
                assert_eq!(tree, flat);
            }
            nodes[2][184] = 0;
            assert!(
                write_resolved_asset_caps(
                    &h,
                    &[],
                    Mode::Map,
                    |id| Some(&nodes[id as usize - 1]),
                    |_| {}
                )
                .is_none()
            );
        }
    }
}
