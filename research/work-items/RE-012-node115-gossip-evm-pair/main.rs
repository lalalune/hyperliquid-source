use read::*;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[no_mangle]
pub static PAIR: fn(&mut Input<'_>) -> Result<Pair, DecodeError> = pair;
#[no_mangle]
pub static ROWS: for<'a> fn(&mut Input<'a>, Read<'a, Pair>) -> Result<Vec<Pair>, DecodeError> =
    rows;
#[no_mangle]
pub static BYTES: for<'a> fn(&mut Input<'a>, Read<'a, u8>) -> Result<Vec<u8>, DecodeError> = bytes;

fn input(data: &[u8], limit: Option<usize>) -> Input<'_> {
    Input {
        reader: SliceReader { slice: data },
        config: Configuration { limit },
        bytes_read: 0,
    }
}
fn main() {
    let mut d = input(&[1, 1, 7, 2, 42, 99], Some(40));
    assert_eq!(
        ROWS(&mut d, pair).unwrap(),
        vec![(Box::from(&[7u8][..]), Box::from(&[42u8, 99][..]))]
    );
    assert_eq!(d.bytes_read, 27);
    assert!(matches!(
        rows(&mut input(&[1, 0, 0], Some(39)), pair),
        Err(DecodeError::LimitExceeded)
    ));
    assert!(matches!(
        PAIR(&mut input(&[2, 1], None)),
        Err(DecodeError::InvalidBytesLength)
    ));
    assert!(matches!(
        PAIR(&mut input(&[1, 7, 3, 0], None)),
        Err(DecodeError::InvalidBytesLength)
    ));
    assert!(matches!(
        PAIR(&mut input(&[1, 7, 3, 0], Some(19))),
        Err(DecodeError::LimitExceeded)
    ));
    for (size, mut prefix) in [
        (0, vec![0]),
        (250, vec![250]),
        (251, vec![251, 251, 0]),
        (65535, vec![251, 255, 255]),
        (65536, vec![252, 0, 0, 1, 0]),
    ] {
        prefix.resize(prefix.len() + size, 0x5a);
        let mut data = prefix.clone();
        data.extend(prefix);
        data.push(0x46);
        let mut d = input(&data, Some(16 + 2 * size));
        let (key, value) = PAIR(&mut d).unwrap();
        assert_eq!(&*key, vec![0x5a; size]);
        assert_eq!(key, value);
        assert_eq!(d.reader.slice, &[0x46]);
        assert_eq!(d.bytes_read, 16 + 2 * size);
        assert!(matches!(
            PAIR(&mut input(&data, Some(15 + 2 * size))),
            Err(DecodeError::LimitExceeded)
        ));
    }
    println!("Rebuilt key/value cases passed for both fields, five widths/boundaries, truncation, budget and remaining input");
}
