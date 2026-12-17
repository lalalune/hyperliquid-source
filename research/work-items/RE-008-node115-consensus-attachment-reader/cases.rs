use super::*;
use attachment_reader::{Error, Reader as VectorReader};
use reader::Error as ScalarError;

fn decoder(input: &[u8], limit: Option<usize>, charged: usize) -> D<'_> {
    D {
        reader: SliceReader { slice: input },
        config: Configuration { limit },
        bytes_read: charged,
    }
}

#[test]
fn raw_callback() {
    for v in 0..=255u8 {
        let input = [v, 99];
        let mut d = decoder(&input, Some(3), 2);
        assert_eq!(byte(&mut d).unwrap(), v);
        assert_eq!((d.bytes_read, d.reader.slice), (3, &input[1..]));
        assert!(matches!(byte(&mut d), Err(DecodeError::LimitExceeded)));
        assert_eq!((d.bytes_read, d.reader.slice), (4, &input[1..]));
    }
    let mut d = decoder(&[], Some(1), 0);
    assert!(matches!(
        byte(&mut d),
        Err(DecodeError::UnexpectedEnd { additional: 1 })
    ));
    assert_eq!(d.bytes_read, 1);
    let mut d = decoder(&[9], Some(usize::MAX), usize::MAX);
    assert!(matches!(byte(&mut d), Err(DecodeError::LimitExceeded)));
    assert_eq!((d.bytes_read, d.reader.slice), (usize::MAX, &[9][..]));
    d.config.limit = None;
    assert_eq!(byte(&mut d).unwrap(), 9);
    assert_eq!(d.bytes_read, usize::MAX);
}

#[test]
fn payload_bypasses_byte_callback() {
    fn unused(_: &mut D<'_>) -> Result<u8, DecodeError> {
        panic!("specialized byte vector must copy the payload")
    }
    for n in [0u16, 1, 250, 251, 256, 65535] {
        let mut input = vec![251];
        input.extend(n.to_le_bytes());
        input.extend((0..n).map(|v| v as u8));
        input.push(0xaa);
        let mut d = decoder(&input, Some(n as usize + 8), 0);
        let bytes = blob(&mut d, unused).unwrap();
        assert_eq!(bytes, &input[3..input.len() - 1]);
        assert_eq!(d.reader.slice, &[0xaa]);
        assert_eq!(d.bytes_read, n as usize + 8);
    }
}

// Compare one native row with the production vector reader at count one.
// The vector charges eight, reserves forty, and refunds forty before the call.
fn one(input: &[u8], limit: Option<usize>, initial: usize) {
    let mut view = VectorReader::new(input, limit.map(|v| v as u64), initial as u64);
    let expected = view.read_attachments();
    let mut d = decoder(input, limit, initial);
    let actual = (|| {
        assert_eq!(u64::decode(&mut d)?, 1);
        if limit.is_some() {
            d.claim_bytes_read(40)?;
            d.bytes_read -= 40;
        }
        attach(&mut d)
    })();
    assert_eq!(view.remaining(), d.reader.slice);
    assert_eq!(view.charged(), d.bytes_read as u64);
    match (expected, actual) {
        (Ok(rows), Ok(Attachment(id, data))) => {
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].id, id);
            assert_eq!(&*rows[0].bytes, data.as_slice());
            assert_eq!(Arc::strong_count(&data), 1);
        }
        (
            Err(
                Error::HashTruncated { additional }
                | Error::Scalar(ScalarError::UnexpectedEnd { additional }),
            ),
            Err(DecodeError::UnexpectedEnd { additional: n }),
        ) => assert_eq!(additional, n as u64),
        (
            Err(Error::Scalar(ScalarError::Invalid {
                expected_raw,
                found_raw,
            })),
            Err(DecodeError::InvalidIntegerType { expected, found }),
        ) => assert_eq!((expected_raw, found_raw), (expected as u8, found as u8)),
        (
            Err(Error::Limit | Error::Scalar(ScalarError::Limit)),
            Err(DecodeError::LimitExceeded),
        ) => (),
        (
            Err(Error::BlobTruncated {
                declared,
                available,
            }),
            Err(DecodeError::InvalidBytesLength),
        ) => {
            assert_eq!(available, d.reader.slice.len() as u64);
            assert!(available < declared);
        }
        _ => panic!(
            "attachment reader divergence at {:?}, {initial}, input {:?}",
            limit, input
        ),
    }
}

#[test]
fn every_prefix_and_budget() {
    let mut count = 0;
    for length in [
        &[0][..],
        &[3],
        &[251, 3, 0],
        &[252, 3, 0, 0, 0],
        &[253, 3, 0, 0, 0, 0, 0, 0, 0],
        &[254],
        &[255],
        &[253, 255, 255, 255, 255, 255, 255, 255, 255],
    ] {
        let mut data = vec![1];
        data.extend(0..32);
        data.extend_from_slice(length);
        data.extend(100..111);
        for end in 1..=data.len() {
            let input = &data[..end];
            for limit in 0..=55 {
                one(input, Some(limit), 2);
                count += 1;
            }
            for initial in [0, usize::MAX - 48, usize::MAX - 47, usize::MAX] {
                one(input, Some(usize::MAX), initial);
                one(input, None, initial);
                count += 2;
            }
        }
    }
    println!("{count} attachment prefix/limit cases");
}
