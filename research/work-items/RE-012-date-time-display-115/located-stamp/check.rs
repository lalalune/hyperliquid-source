use chrono::{Datelike, NaiveDateTime, Timelike};
use located_stamp::{Boundary, Reader, foundation_locate_stamp, foundation_read_stamp};
use owned_stamp::foundation_stamp_error;
use parse_message::Kind;

fn main() {
    let elf = std::fs::read("artifacts/node/115/hl-node").unwrap();
    let reader = |input| Reader {
        scratch: vec![0xaa; 6],
        input,
        cursor: 0,
    };
    let mut counts = [0usize; 8];
    for k in Kind::ALL {
        let old = foundation_stamp_error(k);
        let ptr = core::ptr::from_ref(&*old).addr();
        let msg = old.message.as_ptr();
        let mut state = reader(b"abc\r\n\xc3\xa9");
        state.cursor = 7;
        let new = foundation_locate_stamp(old, &state);
        let next = core::ptr::from_ref(&*new).addr();
        assert_ne!(ptr, next);
        assert_eq!(msg, new.message.as_ptr());
        assert_eq!((new.line, new.column), (2, 2));
        state.cursor = usize::MAX;
        let kept = foundation_locate_stamp(new, &state);
        assert_eq!(next, core::ptr::from_ref(&*kept).addr());
        assert_eq!((kept.line, kept.column), (2, 2));
    }
    for (raw, stop, expect) in [
        (
            &b" \n\r\t"[..],
            4,
            Boundary::Eof {
                code: 5,
                line: 2,
                column: 2,
            },
        ),
        (b" \x0b", 1, Boundary::OtherToken),
        (b"\t5", 1, Boundary::OtherToken),
        (b"\"abc", 4, Boundary::Scanner(4)),
        (b"\"\\k\"", 3, Boundary::Scanner(12)),
        (b"\"\xff\"", 3, Boundary::Scanner(15)),
    ] {
        let mut state = reader(raw);
        let mut out = [0x5a; 16];
        assert_eq!(
            foundation_read_stamp(&mut out, &mut state).err(),
            Some(expect)
        );
        assert_eq!(state.cursor, stop);
        assert_eq!(out, [0x5a; 16]);
        if stop <= 1 || raw.first() != Some(&b'"') {
            assert_eq!(state.scratch, [0xaa; 6]);
        }
    }
    for mask in 0usize..4096 {
        let prefix: String = (0..6)
            .map(|i| [' ', '\r', '\n', '\t'][(mask >> (2 * i)) & 3usize])
            .collect();
        for (raw, text) in [
            (
                "2024-02-29T23:59:60.1234567899",
                "2024-02-29T23:59:60.1234567899",
            ),
            (r"2000-01-01\u00540:0:0", "2000-01-01T0:0:0"),
            ("1900-2-29T12:0:0", "1900-2-29T12:0:0"),
            ("2024-01-01T0:0:0Z", "2024-01-01T0:0:0Z"),
            (r"\u0032\u0030", "20"),
            ("", ""),
            ("🕐", "🕐"),
            (r"\ud83d\udd50", "🕐"),
            (r"\n2000-1-1T0:0:0", "\n2000-1-1T0:0:0"),
        ] {
            let source = format!("pre\n{prefix}\"{raw}\",\n");
            let stop = source.len() - 2;
            let mut state = Reader {
                scratch: vec![0xaa; 6],
                input: source.as_bytes(),
                cursor: 4,
            };
            let mut out = [0xa5; 16];
            let owner = foundation_read_stamp(&mut out, &mut state).unwrap();
            assert_eq!(state.cursor, stop);
            assert_eq!(
                state.scratch,
                if raw.contains('\\') {
                    text.as_bytes()
                } else {
                    &[]
                }
            );
            let mut want = [0xa5; 16];
            match text.parse::<NaiveDateTime>() {
                Ok(v) => {
                    counts[7] += 1;
                    assert!(owner.is_none());
                    let flags = elf[0x46be3b + v.year().rem_euclid(400) as usize];
                    let packed = ((v.year() as u32) << 13) | (v.ordinal() << 4) | flags as u32;
                    for (chunk, n) in want.chunks_exact_mut(4).zip([
                        0,
                        packed,
                        v.num_seconds_from_midnight(),
                        v.nanosecond(),
                    ]) {
                        chunk.copy_from_slice(&n.to_le_bytes());
                    }
                }
                Err(e) => {
                    counts[e.kind() as usize] += 1;
                    let err = owner.as_deref().unwrap();
                    let pos = source.as_bytes()[..stop].iter().fold((1, 0), |(l, c), &b| {
                        if b == 10 { (l + 1, 0) } else { (l, c + 1) }
                    });
                    assert_eq!((err.line, err.column), pos);
                    assert_eq!(err.code, 0);
                    assert_eq!(&*err.message, e.to_string());
                    want[..4].copy_from_slice(&1u32.to_le_bytes());
                    want[8..].copy_from_slice(&core::ptr::from_ref(err).addr().to_le_bytes());
                }
            }
            assert_eq!(out, want);
        }
    }
    println!(
        "7 replacements and 7 retained pointers, 6 stop controls, by kind then success {counts:?}, total {}",
        counts.iter().sum::<usize>()
    );
}
