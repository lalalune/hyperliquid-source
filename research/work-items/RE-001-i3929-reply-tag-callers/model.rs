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

// The status-17 branch uses the third input byte rather than the status.
// Return the number of defined output bytes, leaving the rest untouched.
fn forward(input: &[u8; 112], output: &mut [u8; 112]) -> usize {
    let tag = u16::from_le_bytes([input[0], input[1]]);
    if tag == 420 {
        output[2] = input[2];
        output[..2].copy_from_slice(&419u16.to_le_bytes());
        return 3;
    }
    output.copy_from_slice(input);
    112
}

#[test]
fn staged_offsets_cover_exactly_the_forwarded_tail() {
    for tag in [0u16, 417, 418, 419, 420, 421, u16::MAX] {
        let mut input = std::array::from_fn(|i| i as u8);
        input[..2].copy_from_slice(&tag.to_le_bytes());
        let mut model = [0xcd; 112];
        let count = forward(&input, &mut model);
        let mut staged = [0; 109];
        for i in [0, 16, 32, 48, 64, 80, 93] {
            staged[i..i + 16].copy_from_slice(&input[i + 3..i + 19]);
        }
        let mut result = [0xcd; 112];
        result[2] = input[2];
        if tag == 420 {
            result[..2].copy_from_slice(&419u16.to_le_bytes());
            assert_eq!(count, 3);
        } else {
            result[..2].copy_from_slice(&input[..2]);
            for i in [93, 80, 64, 48, 32, 16, 0] {
                result[i + 3..i + 19].copy_from_slice(&staged[i..i + 16]);
            }
            assert_eq!(count, 112);
        }
        assert_eq!(result, model);
    }
}
