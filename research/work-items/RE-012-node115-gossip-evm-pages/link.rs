//! Retain the actual writer entry points and exercise the rebuilt path.
use batch::*;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[no_mangle]
pub static WRITE_MESSAGE: fn(&&Message, &mut Encoder<Vec<u8>>) -> Result<(), EncodeError> = message;
#[no_mangle]
pub static MEASURE_ROWS: fn(&Vec<Pair>, &mut Encoder<usize>) -> Result<(), EncodeError> = size;
#[no_mangle]
pub static WRITE_LENGTH: fn(&mut Vec<u8>, bool, u64) -> Result<(), EncodeError> = length;
#[no_mangle]
pub static COUNT_LENGTH: fn(&mut usize, bool, u64) -> Result<(), EncodeError> = length;
#[no_mangle]
pub static APPEND_ROWS: fn(&mut Vec<Pair>, &[Pair]) = append;

fn main() {
    let row = (Box::from([1u8, 2]), Box::from([3u8, 4, 5]));
    let mut rows = Vec::new();
    APPEND_ROWS(&mut rows, &[row]);
    let mut out = Encoder {
        config: None,
        output: Vec::new(),
    };
    pair(&rows[0], &mut out).unwrap();
    assert_eq!(out.output, [2, 1, 2, 3, 3, 4, 5]);
    let mut counter = Encoder {
        config: None,
        output: 1usize,
    };
    MEASURE_ROWS(&rows, &mut counter).unwrap();
    assert_eq!(counter.output, 9);
    assert_eq!(
        encode(&Message::Batch(rows), None).unwrap(),
        [0, 1, 2, 1, 2, 3, 3, 4, 5]
    );
    assert_eq!(encode(&Message::Done, None).unwrap(), [1]);
    assert_eq!(encode(&Message::Batch(vec![]), None).unwrap(), [0, 0]);
    for (n, prefix) in [
        (0, vec![0]),
        (250, vec![250]),
        (251, vec![251, 251, 0]),
        (65535, vec![251, 255, 255]),
        (65536, vec![252, 0, 0, 1, 0]),
    ] {
        let mut expected = vec![0, 1, 0];
        expected.extend_from_slice(&prefix);
        expected.resize(expected.len() + n, 0xab);
        let m = Message::Batch(vec![(Box::from([]), vec![0xab; n].into_boxed_slice())]);
        let mut actual = Encoder {
            config: None,
            output: vec![],
        };
        WRITE_MESSAGE(&&m, &mut actual).unwrap();
        assert_eq!(actual.output, expected);
        assert_eq!(encode(&m, Some(n)).unwrap(), expected);
    }
    for big in [false, true] {
        for (n, width) in [
            (0, 1),
            (250, 1),
            (251, 3),
            (65535, 3),
            (65536, 5),
            (u32::MAX as u64, 5),
            (1u64 << 32, 9),
            (u64::MAX, 9),
        ] {
            let mut data = Vec::new();
            let mut len = 0;
            WRITE_LENGTH(&mut data, big, n).unwrap();
            COUNT_LENGTH(&mut len, big, n).unwrap();
            assert_eq!((data.len(), len), (width, width));
        }
    }
    println!("reconstructed pair, row count, Batch and Done, 5 value boundaries, 16 length checks passed");
}
