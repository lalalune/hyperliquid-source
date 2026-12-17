use bincode_fork::{
    Decode, DecodeError as E, DecoderImpl, IntegerType as I, SliceReader,
    de::{QuorumWire, TimeoutWire},
    standard,
};

fn decode<T: Decode>(input: &[u8], limit: u64, used: usize, charge: u64) -> Result<T, E> {
    let mut d = DecoderImpl::new(SliceReader::new(input), standard().with_limit_bytes(limit));
    let result = T::decode(&mut d);
    assert_eq!(d.bytes_read(), charge);
    assert_eq!(d.reader().remaining(), &input[used..]);
    result
}

#[test]
fn scalar_errors_precede_later_charges() {
    for pos in 0..5 {
        let mut data = [0; 14];
        data[pos] = 254;
        let cost = (pos as u64 + 1) * 8;
        assert_eq!(
            decode::<QuorumWire>(&data, cost, pos, cost),
            Err(E::InvalidIntegerType {
                expected: I::U32,
                found: I::U128
            })
        );
        assert_eq!(
            decode::<QuorumWire>(&data, cost - 1, pos, cost),
            Err(E::LimitExceeded)
        );
        assert_eq!(
            decode::<QuorumWire>(&data[..pos + 1], cost, pos + 1, cost),
            Err(E::InvalidIntegerType {
                expected: I::U64,
                found: I::U128
            })
        );
    }
}

fn rows<T: Decode + std::fmt::Debug>(prefix: usize, base: u64, width: u64) {
    let mut input = vec![0; prefix];
    input.push(2);
    let peak = base + 2 * width;
    let start = input.len();
    assert_eq!(
        decode::<T>(&input, peak - 1, start, peak).unwrap_err(),
        E::LimitExceeded
    );
    for n in 0..20 {
        assert_eq!(
            decode::<T>(&input, peak, start, base + width + 20).unwrap_err(),
            E::UnexpectedEnd { additional: 20 - n }
        );
        input.push(42);
    }
    if width == 104 {
        input.push(255);
        assert_eq!(
            decode::<T>(&input, peak, input.len(), base + width + 28).unwrap_err(),
            E::InvalidIntegerType {
                expected: I::U64,
                found: I::Reserved
            }
        );
        *input.last_mut().unwrap() = 1;
    }
    input.extend([0; 9]);
    assert_eq!(
        decode::<T>(&input, peak, input.len(), base + width - 11 + 20).unwrap_err(),
        E::UnexpectedEnd { additional: 20 }
    );
    input.truncate(prefix);
    input.push(253);
    input.extend((u64::MAX / width + 1).to_le_bytes());
    assert_eq!(
        decode::<T>(&input, u64::MAX, input.len(), base).unwrap_err(),
        E::LimitExceeded
    );
}

#[test]
fn reserve_before_signer_and_refund_each_row() {
    rows::<QuorumWire>(37, 80, 96);
    rows::<TimeoutWire>(39, 96, 104);
}

#[test]
fn nested_votes_preserve_order_and_suffix() {
    let mut data = vec![8, 1, 2, 3, 4, 5];
    data.extend([7; 32]);
    data.push(2);
    for signer in [9, 3] {
        data.extend([signer; 20]);
        data.extend([1, 2, 3, 4, 5, 6, 7, 8, 255]);
    }
    data.push(1);
    data.extend([4; 20]);
    data.extend([251, 5, 0, 8, 7, 6, 5, 4, 3, 2, 1, 254, 99]);
    // 8 + 80 + 2*85 + 8 + 104 = 370 peak before the timeout refund.
    let value = decode::<TimeoutWire>(&data, 370, data.len() - 1, 359).unwrap();
    assert_eq!(value.field, 8);
    assert_eq!(value.quorum.fields, [1, 2, 3, 4, 5]);
    assert_eq!(value.quorum.hash, [7; 32]);
    assert_eq!(value.quorum.votes.len(), 2);
    assert_eq!(value.quorum.votes[0].0, [9; 20]);
    assert_eq!(value.quorum.votes[1].0, [3; 20]);
    assert_eq!(value.quorum.votes[1].1.recovery, 255);
    assert_eq!(value.votes.len(), 1);
    let (signer, word, sig) = &value.votes[0];
    assert_eq!((*signer, *word), ([4; 20], 5));
    assert_eq!(sig.limbs, [8, 7, 6, 5, 4, 3, 2, 1]);
    assert_eq!(sig.recovery, 254);
    assert_eq!(
        decode::<TimeoutWire>(&data, 369, 98, 370),
        Err(E::LimitExceeded)
    );
}
