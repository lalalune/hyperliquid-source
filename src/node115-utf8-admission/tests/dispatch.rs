#[path = "../src/dispatch.rs"]
mod dispatch;
use dispatch::first_lead;
use node115_utf8_admission::{validate, Invalid};

#[repr(align(8))]
struct Aligned([u8; 72]);

#[test]
fn ascii_step_peels_or_scans_to_first_high_bit() {
    let mut buf = Aligned([0x7f; 72]);
    for start in 0..8 {
        for len in 1..=64 {
            let span = &mut buf.0[start..start + len];
            for pos in 1..=len {
                if pos < len {
                    span[pos] = 0x80;
                }
                let width = (pos < len).then_some(0);
                assert_eq!(first_lead(span), (pos, width), "{start} {len} {pos}");
                if pos < len {
                    assert_eq!(
                        validate(span),
                        Err(Invalid {
                            valid_up_to: pos,
                            error_len: Some(1),
                        })
                    );
                    span[pos] = 0x7f;
                } else {
                    assert_eq!(validate(span), Ok(()));
                }
            }
        }
    }
}

#[test]
fn resume_after_multibyte_then_reject_or_truncate_across_pair() {
    let mut buf = Aligned([b'a'; 72]);
    for start in 0..8 {
        for pos in 2..=60 {
            let span = &mut buf.0[start..];
            span.fill(b'a');
            span[..2].copy_from_slice(&[0xc2, 0x80]);
            span[pos..pos + 4].copy_from_slice(&[0xf4, 0x8f, 0xbf, 0xbf]);
            assert_eq!(validate(span), Ok(()));
            assert_eq!(first_lead(&span[2..]), (pos - 2, Some(4)));
            for part in 1..4 {
                assert_eq!(
                    validate(&span[..pos + part]),
                    Err(Invalid {
                        valid_up_to: pos,
                        error_len: None,
                    })
                );
                let saved = span[pos + part];
                span[pos + part] = b' ';
                assert_eq!(
                    validate(span),
                    Err(Invalid {
                        valid_up_to: pos,
                        error_len: Some(part as u8),
                    })
                );
                span[pos + part] = saved;
            }
        }
    }
}

#[test]
fn lone_lead_after_ascii_matches_scalar_rejection_kind() {
    for lead in 128..=255 {
        let mut buf = Aligned([0; 72]);
        buf.0[48] = lead;
        let span = &buf.0[..49];
        let (pos, width) = first_lead(span);
        assert_eq!(pos, 48);
        assert_eq!(
            validate(span),
            Err(Invalid {
                valid_up_to: pos,
                error_len: (width.unwrap() == 0).then_some(1),
            })
        );
    }
}
