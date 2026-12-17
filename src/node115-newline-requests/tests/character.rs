#[path = "../src/character.rs"]
mod character;
use character::{CharRequest, write_char};
use node115_newline_requests::write_lines;

#[test]
fn bulk_and_character_requests_share_pending_indent() {
    let mut flag = 0;
    let mut output = Vec::new();
    let mut append = |_: &mut u8, bytes: &[u8]| {
        output.extend_from_slice(bytes);
        0
    };
    assert_eq!(write_lines(b"a\n", &mut flag, &mut append), 0);
    assert_eq!(
        write_char('\u{10a}', &mut flag, |f, req| match req {
            CharRequest::Indent(bytes) => append(f, bytes),
            CharRequest::Character(c) => append(f, c.encode_utf8(&mut [0; 4]).as_bytes()),
        }),
        0
    );
    assert_eq!(flag, 0);
    assert_eq!(
        write_char('\n', &mut flag, |f, req| {
            assert_eq!(req, CharRequest::Character('\n'));
            assert_eq!(*f, 1);
            append(f, b"\n")
        }),
        0
    );
    assert_eq!(write_lines(b"b", &mut flag, append), 0);
    assert_eq!(output, "a\n    \u{10a}\n    b".as_bytes());
}

#[test]
fn failure_before_and_after_flag_store() {
    let mut flag = 255;
    assert_eq!(
        write_char('x', &mut flag, |f, req| {
            assert_eq!(req, CharRequest::Indent(b"    "));
            *f = 7;
            128
        }),
        1
    );
    assert_eq!(flag, 7);
    assert_eq!(
        write_char('x', &mut flag, |f, req| match req {
            CharRequest::Indent(_) => {
                *f = 42;
                0
            }
            CharRequest::Character('x') => {
                assert_eq!(*f, 0);
                *f = 9;
                128
            }
            _ => unreachable!(),
        }),
        128
    );
    assert_eq!(flag, 9);
}
