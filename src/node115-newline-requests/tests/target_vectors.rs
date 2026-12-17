//! Target-grounded boundary and adversarial tests for node #115
//! `0x1686bd0..0x1686e46` newline/indent callback protocol (`RE-014-newline-requests-rust-115`, `#3906`).

use node115_newline_requests::write_lines;

#[test]
fn emits_four_space_indent_only_when_flag_nonzero_and_updates_flag_per_line() {
    let mut flag = 0u8;
    let mut chunks: Vec<Vec<u8>> = Vec::new();
    let status = write_lines(b"a\nb\nc", &mut flag, |_f, piece| {
        chunks.push(piece.to_vec());
        0
    });
    assert_eq!(status, 0);
    assert_eq!(flag, 0); // last chunk had no LF
    assert_eq!(
        chunks,
        vec![
            b"a\n".to_vec(),
            b"    ".to_vec(),
            b"b\n".to_vec(),
            b"    ".to_vec(),
            b"c".to_vec(),
        ]
    );

    // Initial nonzero flag indents the first line; trailing LF leaves flag=1
    let mut flag2 = 1u8;
    let mut chunks2: Vec<Vec<u8>> = Vec::new();
    let status2 = write_lines(b"x\n", &mut flag2, |_f, piece| {
        chunks2.push(piece.to_vec());
        0
    });
    assert_eq!(status2, 0);
    assert_eq!(flag2, 1);
    assert_eq!(chunks2, vec![b"    ".to_vec(), b"x\n".to_vec()]);
}

#[test]
fn normalizes_nonzero_callback_error_to_one_and_stops_immediately() {
    let mut flag = 1u8;
    let mut calls = 0usize;
    // Fail on indent callback with status 7 -> normalized to 1, piece never sent
    let st = write_lines(b"hello\nworld", &mut flag, |_f, _piece| {
        calls += 1;
        7
    });
    assert_eq!(st, 1);
    assert_eq!(calls, 1);
    assert_eq!(flag, 1);

    // Empty input does not invoke callback or mutate flag
    let mut empty_flag = 1u8;
    let mut empty_calls = 0usize;
    assert_eq!(
        write_lines(b"", &mut empty_flag, |_, _| {
            empty_calls += 1;
            0
        }),
        0
    );
    assert_eq!(empty_calls, 0);
    assert_eq!(empty_flag, 1);
}
