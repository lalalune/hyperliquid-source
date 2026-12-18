use node115_raw_history_retention::leaf::{InvalidLeaf, Leaf, Side};
fn digest(x: u64) -> [u8; 32] {
    std::array::from_fn(|i| (x.rotate_left(i as u32) as u8).wrapping_add(i as u8))
}
fn rows(l: &Leaf) -> Vec<(u64, [u8; 32])> {
    (0..l.len()).map(|i| l.entry(i).unwrap()).collect()
}
#[test]
fn every_size_and_position_with_unsigned_boundaries() {
    let mut cases = 0;
    for base in [0, 1 << 63, u64::MAX - 24] {
        for len in 0..=11 {
            for pos in 0..=len {
                let mut image = [0xa5; 456];
                image[450..452].copy_from_slice(&(len as u16).to_le_bytes());
                let mut expected = Vec::new();
                for i in 0..len {
                    let k = base + 2 * i as u64 + 1;
                    image[360 + 8 * i..368 + 8 * i].copy_from_slice(&k.to_le_bytes());
                    image[32 * i..32 * (i + 1)].copy_from_slice(&digest(k));
                    expected.push((k, digest(k)));
                }
                let mut leaf = Leaf::from_image(image).unwrap();
                let k = base + 2 * pos as u64;
                expected.insert(pos, (k, digest(k)));
                match leaf.insert_at(pos, k, digest(k)).unwrap() {
                    None => {
                        assert!(len < 11);
                        assert_eq!(rows(&leaf), expected);
                    }
                    Some(split) => {
                        assert_eq!(len, 11);
                        // Independent target-derived pivot expectations, not the implementation's match.
                        let pivot = [4, 4, 4, 4, 4, 5, 5, 6, 6, 6, 6, 6][pos];
                        assert_eq!(split.promoted.0, base + 2 * pivot + 1);
                        let (lc, rc) = if pos <= 4 || pos == 6 { (5, 6) } else { (6, 5) };
                        assert_eq!((leaf.len(), split.right.len()), (lc, rc));
                        let mut actual = rows(&leaf);
                        actual.push(split.promoted);
                        actual.extend(rows(&split.right));
                        assert_eq!(actual, expected);
                        let selected = if split.inserted_side == Side::Left {
                            &leaf
                        } else {
                            &split.right
                        };
                        assert_eq!(selected.entry(split.inserted_index), Some((k, digest(k))));
                        assert_eq!(&split.right.image()[352..360], &[0; 8]);
                    }
                }
                // Opaque left parent/index/padding must not be overwritten.
                assert_eq!(&leaf.image()[352..360], &[0xa5; 8]);
                assert_eq!(&leaf.image()[448..450], &[0xa5; 2]);
                assert_eq!(&leaf.image()[452..], &[0xa5; 4]);
                cases += 1;
            }
        }
    }
    assert_eq!(cases, 234);
}
#[test]
fn rejected_adapter_inputs_leave_storage_unchanged() {
    let mut leaf = Leaf::empty();
    leaf.insert_at(0, 7, digest(7)).unwrap();
    for (index, key, error) in [
        (2, 8, InvalidLeaf::Position),
        (0, 7, InvalidLeaf::Order),
        (1, 6, InvalidLeaf::Order),
    ] {
        let before = leaf.clone();
        assert_eq!(leaf.insert_at(index, key, [0; 32]), Err(error));
        assert_eq!(leaf, before);
    }
    for count in [12u16, 65535] {
        let mut image = [0; 456];
        image[450..452].copy_from_slice(&count.to_le_bytes());
        assert_eq!(Leaf::from_image(image), Err(InvalidLeaf::Count));
    }
    let mut image = [0; 456];
    image[450] = 2;
    assert_eq!(Leaf::from_image(image), Err(InvalidLeaf::Order));
}
