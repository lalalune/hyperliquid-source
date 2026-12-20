//! Exercise the independent readers. These bytes are synthetic, all lengths fit in one byte.
use super::*;

fn decoder(input: &[u8]) -> DecoderImpl<SliceReader<'_>, Configuration> {
    DecoderImpl {
        reader: SliceReader { slice: input },
        config: Configuration { limit: None },
        bytes_read: 0,
    }
}

fn row(out: &mut Vec<u8>, key: u8, weight: u8) {
    out.extend([key; 20]);
    out.push(weight);
}

fn first() -> Vec<u8> {
    let mut bytes = vec![1, 2];
    row(&mut bytes, 3, 11);
    row(&mut bytes, 3, 12);
    bytes.push(1);
    bytes.extend([7; 20]);
    bytes
}

#[test]
fn independent_options_preserve_the_suffix() {
    for stakes in [false, true] {
        for set in [false, true] {
            let mut bytes = if stakes { first() } else { vec![0] };
            bytes.push(u8::from(set));
            if set {
                bytes.push(1);
                bytes.extend([9; 20]);
            }
            bytes.extend([0, 0xff]);
            let mut d = decoder(&bytes);
            let Snapshot(Prefix(group, keys), tail) = Snapshot::read(&mut d).unwrap();
            assert_eq!(group.is_some(), stakes);
            assert_eq!(keys.is_some(), set);
            if let Some(Group(weights, members)) = group {
                assert_eq!(members.into_iter().collect::<Vec<_>>(), [[7; 20]]);
                assert!(matches!(weights, Weights::Small(rows) if rows == [([3; 20],12)]));
            }
            if let Some(keys) = keys {
                assert_eq!(keys.into_iter().collect::<Vec<_>>(), [[9; 20]]);
            }
            assert!(matches!(tail, Weights::Small(rows) if rows.is_empty()));
            assert_eq!(d.reader.slice, &[0xff]);
        }
    }
}

#[test]
fn invalid_tags_before_and_after_the_first_allocation() {
    for bad in 2..=255 {
        for (mut bytes, name) in [(Vec::new(), "ValidatorStakes"), (first(), "BTreeSet")] {
            bytes.extend([bad, 0x55]);
            let mut d = decoder(&bytes);
            let Err(DecodeError::UnexpectedVariant {
                found,
                type_name,
                allowed: AllowedEnumVariants::Range { min: 0, max: 1 },
            }) = Snapshot::read(&mut d)
            else {
                panic!("invalid option tag accepted or wrong error");
            };
            assert!(type_name.contains(name));
            assert_eq!(found, u32::from(bad));
            assert_eq!(d.reader.slice, &[0x55]);
        }
    }
}

#[test]
fn truncations_in_both_readers_and_the_64_key_boundary() {
    for n in [64, 65] {
        let mut bytes = first();
        bytes.extend([1, 1]);
        bytes.extend([5; 20]);
        bytes.push(n);
        for i in (0..n).rev() {
            row(&mut bytes, i, i + 1);
        }
        for end in 0..bytes.len() {
            let mut d = decoder(&bytes[..end]);
            assert!(matches!(
                Snapshot::read(&mut d),
                Err(DecodeError::UnexpectedEnd { .. })
            ));
        }
        let mut d = decoder(&bytes);
        let tail = Snapshot::read(&mut d).unwrap().1;
        match tail {
            Weights::Small(rows) => {
                assert_eq!((n, rows.len()), (64, 64));
                assert_eq!(rows[0], ([0; 20], 1));
            }
            Weights::Large(rows) => {
                assert_eq!((n, rows.len()), (65, 65));
                assert_eq!(rows[&[64; 20]], 65);
            }
        }
        assert!(d.reader.slice.is_empty());
    }
}
