use bincode_fork::de::BlockSignature;
use bincode_fork::{
    Encode, EncodeError, EncoderImpl, SizeWriter, SliceWriter, encode_size, encode_to_vec, standard,
};
use std::collections::VecDeque;

type Row = ([u8; 20], BlockSignature);

fn row(id: u8) -> Row {
    (
        [id; 20],
        BlockSignature {
            limbs: [0, 250, 251, 65535, 65536, 1 << 32, 1, 2],
            recovery: id,
        },
    )
}

fn wire(id: u8) -> Vec<u8> {
    let mut bytes = vec![id; 20];
    bytes.extend([0, 250, 251, 251, 0, 251, 255, 255]);
    bytes.extend([252, 0, 0, 1, 0, 253, 0, 0, 0, 0, 1, 0, 0, 0, 1, 2, id]);
    bytes
}

#[test]
fn one_length_across_the_wrap() {
    let mut rows = VecDeque::with_capacity(2);
    assert_eq!(encode_to_vec(&rows, standard()).unwrap(), [0]);
    rows.push_back(row(1));
    rows.push_back(row(2));
    rows.pop_front();
    rows.push_back(row(3));
    assert!(!rows.as_slices().1.is_empty());
    let mut expected = vec![2];
    expected.extend(wire(2));
    expected.extend(wire(3));
    assert_eq!(
        encode_size(&rows, standard()).unwrap(),
        expected.len() as u64
    );
    assert_eq!(encode_to_vec(&rows, standard()).unwrap(), expected);
}

#[test]
fn size_overflow_retains_only_complete_writes() {
    // Deque length, 20-byte address, eight varints and recovery byte.
    let rows = VecDeque::from([row(7)]);
    let steps = [1, 20, 1, 1, 1, 2, 1, 2, 1, 4, 1, 8, 1, 1, 1];
    let mut used = 0;
    for step in steps {
        for spare in 0..step {
            let start = u64::MAX - used - spare;
            let mut e = EncoderImpl::new(SizeWriter::with_initial(start), standard());
            assert!(matches!(
                rows.encode(&mut e),
                Err(EncodeError::Other("size overflow"))
            ));
            assert_eq!(e.into_writer().bytes_written, start + used);
        }
        used += step;
    }
    let mut exact = EncoderImpl::new(SizeWriter::with_initial(u64::MAX - used), standard());
    rows.encode(&mut exact).unwrap();
    assert_eq!(exact.into_writer().bytes_written, u64::MAX);
}

#[test]
fn short_address_and_long_length_prefix() {
    let rows = VecDeque::from([row(7)]);
    let mut buf = [0xaa; 20];
    let mut e = EncoderImpl::new(SliceWriter::new(&mut buf), standard());
    assert!(matches!(
        rows.encode(&mut e),
        Err(EncodeError::UnexpectedEnd)
    ));
    assert_eq!(e.into_writer().bytes_written(), 1);
    assert_eq!(buf[0], 1);
    assert_eq!(&buf[1..], &[0xaa; 19]);

    let rows: VecDeque<_> = (0..251).map(|_| row(0)).collect();
    let mut e = EncoderImpl::new(SizeWriter::with_initial(u64::MAX - 1), standard());
    assert!(matches!(
        rows.encode(&mut e),
        Err(EncodeError::Other("size overflow"))
    ));
    assert_eq!(e.into_writer().bytes_written, u64::MAX);
    assert_eq!(
        &encode_to_vec(&rows, standard()).unwrap()[..3],
        &[251, 251, 0]
    );
}
