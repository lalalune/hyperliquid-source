use super::*;

fn reader(input: &[u8], limit: usize) -> DecoderImpl<SliceReader<'_>, Configuration> {
    DecoderImpl {
        reader: SliceReader { slice: input },
        config: Configuration { limit: Some(limit) },
        bytes_read: 0,
    }
}

#[test]
fn wire_and_truncation() {
    assert_eq!(size_of::<GreetingHash>(), 128);
    assert_eq!(size_of::<Proof<Vec<Sig>>>(), 80);
    assert_eq!(size_of::<Proof<Map>>(), 96);
    assert_eq!(size_of::<Sig>(), 72);
    assert_eq!(size_of::<(Key, Sig)>(), 96);
    for kind in 0..=2 {
        let mut wire = vec![0, 1, 42, 7, kind];
        if kind == 2 {
            for i in 0..3 {
                wire.extend([i, i + 1]);
                wire.extend([i + 2; 2048]);
            }
        } else {
            wire.extend([1; 32]);
            for i in 0..2 {
                wire.push(1);
                if kind == 1 {
                    wire.extend([i; 20]);
                }
                wire.extend([1, 2, 3, 4, 5, 6, 7, 8, 9]);
            }
            wire.extend([2; 32]);
        }
        for end in 0..wire.len() {
            assert!(AbciStreamGreeting::decode(&mut reader(&wire[..end], 10000)).is_err());
        }
        println!("kind={kind} rejected cuts={}", wire.len());
        wire.push(99);
        let mut d = reader(&wire, 10000);
        let Ok(AbciStreamGreeting::Kind0 { blob, at_98, hash }) =
            AbciStreamGreeting::decode(&mut d)
        else {
            panic!()
        };
        assert_eq!((blob, at_98), (vec![42], 7));
        assert_eq!(d.reader.slice, [99]);
        match hash {
            GreetingHash::Signatures(Proof(a, l, r), z) => {
                assert_eq!(kind, 0);
                assert_eq!((a.0, z.0), ([1; 32], [2; 32]));
                assert_eq!(l[0].0 .0, [1, 2, 3, 4]);
                assert_eq!(r[0].0 .1, [5, 6, 7, 8]);
            }
            GreetingHash::Maps(Proof(_, Map::Small(l), Map::Small(r)), _) => {
                assert_eq!(kind, 1);
                assert_eq!((l[0].0, r[0].0), ([0; 20], [1; 20]));
            }
            GreetingHash::Fixed(x) => {
                assert_eq!(kind, 2);
                assert_eq!((x[0].a, x[1].b, x[2].buf.0 .0[2047]), (0, 2, 4));
            }
            _ => panic!(),
        }
    }
}

#[test]
fn corruption() {
    assert!(matches!(
        GreetingHash::decode(&mut reader(&[3], 4)),
        Err(DecodeError::UnexpectedVariant {
            type_name: "GreetingHash",
            found: 3,
            ..
        })
    ));
    let mut wire = vec![0; 33];
    wire.extend([1, 255]);
    let mut d = reader(&wire, 116);
    assert!(matches!(
        GreetingHash::decode(&mut d),
        Err(DecodeError::InvalidIntegerType {
            expected: IntegerType::U64,
            found: IntegerType::Reserved
        })
    ));
    assert_eq!(d.bytes_read, 76);
    let mut d = reader(&wire, 115);
    assert!(matches!(
        GreetingHash::decode(&mut d),
        Err(DecodeError::LimitExceeded)
    ));
    assert_eq!(d.bytes_read, 116);
    assert_eq!(d.reader.slice, [255]);
    assert!(matches!(
        GreetingHash::decode(&mut reader(&[2, 255], 12)),
        Err(DecodeError::InvalidIntegerType {
            expected: IntegerType::Usize,
            ..
        })
    ));
    println!(
        "bad selector, invalid limb charge 76, precharge 116 > 115, invalid fixed usize rejected"
    );
}
