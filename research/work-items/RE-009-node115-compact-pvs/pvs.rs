use node115_abci::abci_hash::{
    ReductionNode, ReductionRow, blake3_hash, compact_exchange::compact_exchange_rows,
};

// Logical destinations, not native layout. Only model inline appends with spare capacity.
#[derive(Debug, PartialEq)]
enum Cell {
    Vacant,
    Children(Vec<Cell>),
    Leaf(Vec<u8>),
}

impl Cell {
    fn pair() -> Self {
        Self::Children(vec![Self::Vacant, Self::Vacant])
    }

    // 0x41ae280, specialized to the two singleton lists at both levels.
    fn visit(&mut self, input: &[u8]) -> Result<(), u8> {
        if *self == Self::Vacant {
            *self = Self::pair();
        }
        let Self::Children(children) = self else {
            return Err(1);
        };
        if children.len() != 2 {
            return Err(3);
        }
        for (i, child) in children.iter_mut().enumerate() {
            if input.len() == 16 {
                child.visit(&input[i * 8..i * 8 + 8])?;
            } else {
                if *child == Self::Vacant {
                    *child = Self::Leaf(Vec::new());
                }
                let Self::Leaf(bytes) = child else {
                    return Err(0);
                };
                if i == 0 {
                    bytes.extend_from_slice(input);
                }
            }
        }
        Ok(()) // AL = 4
    }

    fn row(self, index: u64) -> ReductionRow {
        let value = match self {
            Self::Children(c) => ReductionNode::Nested(
                c.into_iter()
                    .enumerate()
                    .map(|(i, v)| v.row(i as u64))
                    .collect(),
            ),
            Self::Leaf(bytes) => ReductionNode::Leaf(blake3_hash(&bytes)),
            Self::Vacant => unreachable!("only finalize after a successful visit"),
        };
        ReductionRow { index, value }
    }
}

fn pvs(image: &[u8]) -> Option<ReductionRow> {
    let image: &[u8; 0x42c8] = image.try_into().ok()?;
    let mut root = Cell::pair();
    root.visit(&image[0x4240..0x4250]).unwrap();
    Some(root.row(27))
}

#[test]
fn compact() {
    let mut image = [0u8; 0x42c8];
    image[0x4248..0x4250].fill(255);
    let base = compact_exchange_rows(&image, 0).unwrap();
    println!(
        "integrated {:?}",
        base.iter().map(|r| r.index).collect::<Vec<_>>()
    );
    let row = pvs(&image).unwrap();
    let ReductionNode::Nested(pair) = &row.value else {
        panic!()
    };
    assert_eq!((row.index, pair.len()), (27, 2));
    // Independent Python BLAKE3 reference for eight zero and eight ff bytes.
    let expected = [
        "71e0a99173564931c0b8acc52d2685a8e39c64dc52e3d02390fdac2a12b155cb",
        "73919af90e1fee9f2c6585e4534a6fa9e04931c0090b9c7ab9e631b16d8c8da0",
    ];
    for (i, q) in pair.iter().enumerate() {
        let ReductionNode::Nested(leaves) = &q.value else {
            panic!()
        };
        assert_eq!((q.index, leaves.len()), (i as u64, 2));
        for (j, leaf) in leaves.iter().enumerate() {
            let ReductionNode::Leaf(hash) = leaf.value else {
                panic!()
            };
            assert_eq!(leaf.index, j as u64);
            let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
            println!("after 27.{i}.{j} {hex}");
            assert_eq!(
                hex,
                if j == 0 {
                    expected[i]
                } else {
                    "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
                }
            );
        }
    }
    assert_eq!(base.iter().find(|r| r.index == 27), Some(&row));
    assert!(pvs(&image[..0x42c7]).is_none());
    assert!(pvs(&[0; 0x42c9]).is_none());
    for pos in 0x423f..=0x4250 {
        image[pos] ^= 1;
        let projected = pvs(&image).unwrap();
        let integrated = compact_exchange_rows(&image, 0).unwrap();
        assert_eq!(integrated.iter().find(|r| r.index == 27), Some(&projected));
        let ReductionNode::Nested(changed) = projected.value else {
            panic!()
        };
        for i in 0..2 {
            let ReductionNode::Nested(a) = &pair[i].value else {
                panic!()
            };
            let ReductionNode::Nested(b) = &changed[i].value else {
                panic!()
            };
            assert_eq!(a[1], b[1]);
            assert_eq!(a[0] != b[0], pos / 8 == 0x4240 / 8 + i);
        }
        image[pos] ^= 1;
    }
}

#[test]
fn short_circuit() {
    use Cell::*;
    let words = [7; 16];
    assert_eq!(Leaf(vec![]).visit(&words), Err(1));
    assert_eq!(Children(vec![]).visit(&words), Err(3));
    let mut dst = Children(vec![Children(vec![Vacant, Cell::pair()]), Vacant]);
    assert_eq!(dst.visit(&words), Err(0));
    assert_eq!(
        dst,
        Children(vec![Children(vec![Leaf(vec![7; 8]), Cell::pair()]), Vacant])
    );
}
