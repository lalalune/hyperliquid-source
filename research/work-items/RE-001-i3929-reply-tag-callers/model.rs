// Static result of the selected branch, assuming the cleanup call returns.
#[derive(Debug, PartialEq)]
enum Cleanup {
    Skip,
    Payload,
    Whole,
}

fn inline(status: u8, tag: u16) -> Option<(Cleanup, [u8; 3])> {
    if status == 0x11 {
        return None; // sibling path outside this model
    }
    let action = match tag {
        419 => Cleanup::Skip,
        418 => Cleanup::Payload,
        _ => Cleanup::Whole,
    };
    Some((action, [0xa3, 1, status]))
}

#[test]
fn compare_with_outlined_argument_offsets() {
    for tag in 0..=u16::MAX {
        let offset = if tag == 419 {
            None
        } else if tag == 418 {
            Some(8)
        } else {
            Some(0)
        };
        let (action, _) = inline(0, tag).unwrap();
        let argument = match action {
            Cleanup::Skip => None,
            Cleanup::Payload => Some(0xf8),
            Cleanup::Whole => Some(0xf0),
        };
        assert_eq!(argument, offset.map(|n| 0xf0 + n));
    }
    for status in 0..=u8::MAX {
        for tag in [0, 417, 418, 419, 420, u16::MAX] {
            match inline(status, tag) {
                None => assert_eq!(status, 17),
                Some((_, bytes)) => {
                    assert_ne!(status, 17);
                    assert_eq!(u16::from_le_bytes([bytes[0], bytes[1]]), 419);
                    assert_eq!(bytes[2], status);
                }
            }
        }
    }
}
