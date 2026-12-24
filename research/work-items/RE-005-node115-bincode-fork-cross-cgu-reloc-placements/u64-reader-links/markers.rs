use bincode_fork::*;

#[test]
fn every_lead_and_cut() {
    let mut wire = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9];
    for tag in 0..=255 {
        wire[0] = tag;
        for n in 1..=10 {
            let mut d = DecoderImpl {
                config: Configuration { limit: Some(8) },
                bytes_read: 0,
                reader: SliceReader { slice: &wire[..n] },
            };
            let result = u64::decode(&mut d);
            assert_eq!(d.bytes_read, 8);
            let consumed = n - d.reader.slice.len();
            if tag >= 254 {
                let Err(DecodeError::InvalidIntegerType { expected, found }) = result else {
                    panic!("wrong rejection");
                };
                assert_eq!(expected as u8, if n < 9 { 3 } else { 2 });
                assert_eq!(found as u8, if tag == 254 { 4 } else { 12 });
                assert_eq!(consumed, usize::from(n < 9));
                continue;
            }
            let (width, value) = match tag {
                251 => (3, 0x0201),
                252 => (5, 0x04030201),
                253 => (9, 0x0807060504030201),
                _ => (1, u64::from(tag)),
            };
            if n < width {
                assert!(matches!(result, Err(DecodeError::UnexpectedEnd { additional })
                    if additional == width - n));
                assert_eq!(consumed, 1);
            } else {
                assert_eq!(result.unwrap(), value);
                assert_eq!(consumed, width);
            }
        }
    }
}
