use node115_http_header_block::{Error, Group, Name, append_block};
use node115_http_header_writer::append;

#[test]
fn empty_map_and_exact_fit() {
    let mut buf = *b"P...";
    assert_eq!(append_block(&[], &[], false, &mut buf[..3], 1), Ok(3));
    assert_eq!(&buf, b"P\r\n.");
}

#[test]
fn terminates_once_after_spelling_exhaustion() {
    let name = Name::Custom(b"x-tag");
    let primary = [Group {
        name,
        values: &[b"", b"v"],
    }];
    let spelling = [Group {
        name,
        values: &[b"x-TAG"],
    }];
    let expected = b"P:x-TAG:\r\nX-Tag: v\r\n\r\n";
    let required = expected.len();
    let mut buf = [b'.'; 32];
    buf[..2].copy_from_slice(b"P:");
    let before = buf;
    for free in 0..=1 {
        let limit = required - 2 + free;
        assert_eq!(
            append_block(&primary, &spelling, true, &mut buf[..limit], 2),
            Err(Error::Capacity { required })
        );
        assert_eq!(buf, before);
    }
    assert_eq!(
        append_block(&primary, &spelling, true, &mut buf, 2),
        Ok(required)
    );
    assert_eq!(&buf[..required], expected);
    assert_eq!(&buf[required..], &before[required..]);
    let mut lines = before;
    assert_eq!(
        append(&primary, &spelling, true, &mut lines, 2),
        Ok(required - 2)
    );
    assert_eq!(&lines[..required - 2], &expected[..required - 2]);
    assert_eq!(&lines[required - 2..], &before[required - 2..]);
}

#[test]
fn too_short_for_delimiter_preserves_prefix_and_validation() {
    let mut buf = *b"P.";
    for size in 1..=2 {
        assert_eq!(
            append_block(&[], &[], true, &mut buf[..size], 1),
            Err(Error::Capacity { required: 3 })
        );
    }
    let bad = [Group {
        name: Name::Builtin(81),
        values: &[b""],
    }];
    assert_eq!(
        append_block(&bad, &[], false, &mut buf, 1),
        Err(Error::InvalidOrdinal {
            map: node115_http_header_block::Map::Primary,
            index: 0
        })
    );
    assert_eq!(
        append_block(&[], &[], false, &mut buf, 3),
        Err(Error::UsedBounds)
    );
    assert_eq!(&buf, b"P.");
}
