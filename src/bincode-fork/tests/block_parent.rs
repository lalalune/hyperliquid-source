use bincode_fork::{
    AllowedEnumVariants, Decode, DecodeError as E, DecoderImpl, SliceReader,
    de::BlockParentWire as Parent, standard,
};

fn read(data: &[u8], limit: u64, consumed: usize, cost: u64) -> Result<Parent, E> {
    let mut d = DecoderImpl::new(SliceReader::new(data), standard().with_limit_bytes(limit));
    let result = Parent::decode(&mut d);
    assert_eq!(d.reader().remaining(), &data[consumed..]);
    assert_eq!(d.bytes_read(), cost);
    result
}

fn invalid(type_name: &'static str, found: u32) -> Result<Parent, E> {
    Err(E::UnexpectedVariant {
        type_name,
        allowed: &AllowedEnumVariants::Range { min: 0, max: 1 },
        found,
    })
}

#[test]
fn parent_preserves_full_discriminant() {
    let data = [252, 1, 0, 0, 128, 55];
    assert_eq!(read(&data, 3, 0, 4), Err(E::LimitExceeded));
    assert_eq!(read(&data, 4, 5, 4), invalid("BlockParent", 0x80000001));
    let mut qc = vec![251, 0, 0];
    qc.extend([0; 38]);
    qc.push(255);
    assert!(matches!(read(&qc, 84, 41, 84), Ok(Parent::Quorum(_))));
}

#[test]
fn timeout_option_is_one_raw_byte() {
    let mut data = [0; 43];
    data[0] = 1;
    assert_eq!(read(&data[..41], 100, 41, 101), Err(E::LimitExceeded));
    assert_eq!(
        read(&data[..41], 101, 41, 101),
        Err(E::UnexpectedEnd { additional: 1 })
    );
    assert!(matches!(
        read(&data, 101, 42, 101),
        Ok(Parent::Timeout { extra: None, .. })
    ));
    for tag in 2..=255 {
        data[41] = tag;
        assert_eq!(
            read(&data, 101, 42, 101),
            invalid(
                "core::option::Option<node::consensus::types::Qc>",
                tag.into()
            )
        );
    }
}

#[test]
fn some_reads_an_independent_quorum() {
    let mut data = [0; 81];
    data[0] = 1;
    data[2] = 3;
    data[41] = 1;
    data[42] = 7;
    data[80] = 255;
    assert_eq!(read(&data, 101, 42, 109), Err(E::LimitExceeded));
    let Parent::Timeout {
        certificate,
        extra: Some(q),
    } = read(&data, 181, 80, 181).unwrap()
    else {
        panic!()
    };
    assert_eq!(certificate.quorum.fields[0], 3);
    assert_eq!(q.fields[0], 7);
}
