use bincode_fork::{
    de::ClientBlocksErrorWire::{Pair, Unit},
    enc::{GossipResponseRef::ClientBlocksError as Reply, encode_to_vec_sized},
    *,
};
#[test]
fn tags_and_payload_shapes() {
    for index in 0..=6 {
        let unit = Unit(index);
        let pair = Pair {
            index,
            fields: [251, 250],
        };
        let (valid, invalid, mut wire) = if matches!(index, 1 | 5 | 6) {
            (pair, unit, vec![0, 1, 0, 251, 251, 0, 250])
        } else {
            (unit, pair, vec![0, 1, 0])
        };
        wire[2] = index as u8;
        assert_eq!(
            encode_to_vec_sized(&Reply(&valid), standard()).unwrap(),
            wire
        );
        let mut dst = [0xcc; 21];
        assert!(encode_into_slice(Reply(&invalid), &mut dst, standard()).is_err());
        assert_eq!(dst, [0xcc; 21]);
    }
    for index in [7, 251, u32::MAX] {
        assert!(encode_size(Reply(&Unit(index)), standard()).is_err());
        assert!(
            encode_size(
                Reply(&Pair {
                    index,
                    fields: [0; 2]
                }),
                standard()
            )
            .is_err()
        );
    }
}
#[test]
fn second_scalar_short_write() {
    let error = Pair {
        index: 5,
        fields: [1, 65536],
    };
    let mut dst = [0xcc; 8];
    assert_eq!(
        encode_into_slice(Reply(&error), &mut dst, standard()),
        Err(EncodeError::UnexpectedEnd)
    );
    assert_eq!(dst, [0, 1, 5, 1, 252, 204, 204, 204]);
}
