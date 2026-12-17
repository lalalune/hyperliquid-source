//! Archive identifier dispatch at node #115 0x18c10c0.
use node115_archive_block::{EvmArchiveBlock, EvmBlockWire};
use rmp_serde::decode::Error;

type Row = EvmArchiveBlock<u64, u8, u8, Vec<u8>, [u8; 20]>;

fn decode(marker: u8, key: &[u8]) -> Result<Row, Error> {
    let mut input = vec![0x95, 0x81];
    let width = match marker {
        0xa0 => 0,
        0xc4 | 0xd9 => 1,
        0xc5 | 0xda => 2,
        0xc6 | 0xdb => 4,
        _ => unreachable!(),
    };
    if width == 0 {
        assert!(key.len() < 32);
        input.push(marker | key.len() as u8);
    } else {
        input.push(marker);
        input.extend_from_slice(&(key.len() as u32).to_be_bytes()[4 - width..]);
    }
    input.extend_from_slice(key);
    input.extend([1, 0x90, 0x90, 0x90, 0xc0]);
    Row::decode(&input)
}

#[test]
fn archive_identifier_dispatch() {
    for marker in [0xc4, 0xc5, 0xc6, 0xa0, 0xd9, 0xda, 0xdb] {
        let binary = matches!(marker, 0xc4..=0xc6);
        let key = *b"Reth115";
        assert_eq!(
            decode(marker, &key).unwrap().block,
            EvmBlockWire::Reth115(1)
        );
        for wrong in [&key[..6], b"Reth115\0"] {
            assert!(matches!(decode(marker, wrong), Err(Error::Syntax(_))));
        }
        let mut counts = [0; 3];
        for pos in 0..key.len() {
            for byte in 0..=u8::MAX {
                if key[pos] == byte {
                    continue;
                }
                let mut changed = key;
                changed[pos] = byte;
                match decode(marker, &changed).unwrap_err() {
                    Error::Utf8Error(e) if !binary && byte >= 128 => {
                        assert_eq!(e.valid_up_to(), pos);
                        counts[2] += 1;
                    }
                    Error::Syntax(message) if binary || byte < 128 => {
                        assert!(message.contains("unknown variant"));
                        assert!(message.contains("Reth115"));
                        if byte >= 128 {
                            assert!(message.contains(&*String::from_utf8_lossy(&changed)));
                        }
                        counts[usize::from(byte >= 128)] += 1;
                    }
                    other => panic!("marker {marker:x} key {changed:?} got {other:?}"),
                }
            }
        }
        println!(
            "marker={marker:02x} ascii_unknown={} lossy_unknown={} utf8_error={}",
            counts[0], counts[1], counts[2]
        );
        assert_eq!(counts, if binary { [889, 896, 0] } else { [889, 0, 896] });
    }
}
