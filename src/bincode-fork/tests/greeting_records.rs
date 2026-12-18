use bincode_fork::{
    Encode, EncodeError, EncoderImpl, Writer, abci::GreetingHash, encode_size, encode_to_vec,
    standard, wire_compat::bulk_record_decoder::Record,
};

#[derive(Default)]
struct Chunks {
    writes: Vec<Vec<u8>>,
    fail_at: Option<usize>,
}
impl Writer for Chunks {
    fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        if self.fail_at == Some(self.writes.len()) {
            return Err(EncodeError::UnexpectedEnd);
        }
        self.writes.push(bytes.to_vec());
        Ok(())
    }
}

#[test]
fn three_records_in_wire_order_with_partial_writes() {
    let value = GreetingHash::Fixed(Box::new([
        Record {
            bytes: [0x11; 2048],
            fields: [0, 250],
        },
        Record {
            bytes: [0x22; 2048],
            fields: [251, 65535],
        },
        Record {
            bytes: [0x33; 2048],
            fields: [65536, u64::MAX],
        },
    ]));
    let expected = vec![
        vec![2],
        vec![0],
        vec![250],
        vec![0x11; 2048],
        vec![251],
        vec![251, 0],
        vec![251],
        vec![255, 255],
        vec![0x22; 2048],
        vec![252],
        vec![0, 0, 1, 0],
        vec![253],
        vec![255; 8],
        vec![0x33; 2048],
    ];
    let wire = expected.concat();
    assert_eq!(encode_to_vec(&value, standard()).unwrap(), wire);
    assert_eq!(encode_size(&value, standard()).unwrap(), wire.len() as u64);
    for stop in 0..=expected.len() {
        let writer = Chunks {
            writes: vec![],
            fail_at: Some(stop),
        };
        let mut encoder = EncoderImpl::new(writer, standard());
        let res = value.encode(&mut encoder);
        if stop == expected.len() {
            res.unwrap();
        } else {
            assert!(matches!(res, Err(EncodeError::UnexpectedEnd)));
        }
        assert_eq!(encoder.into_writer().writes, expected[..stop]);
    }
}
