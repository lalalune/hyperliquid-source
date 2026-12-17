#![forbid(unsafe_code)]
//! RE-009 #3910. Text only, ending before the process boundary.
#[allow(dead_code)]
#[path = "../../RE-009-node115-restore-directory-copy/files.rs"]
mod copy_model;

use copy_model::Prepared;
use node115_db::db_home::COPY_HEIGHT_FILE;
use node115_db::db_home::publish::{STAGING_DIR, generated_name};
use std::{borrow::Cow, fs::File, os::unix::fs::FileExt};

// #115 .rodata VA equals file offset. For .text subtract 0x1000.
fn read<const N: usize>(offset: u64) -> [u8; N] {
    let mut bytes = [0; N];
    File::open("../../../../artifacts/node/115/hl-node")
        .unwrap()
        .read_exact_at(&mut bytes, offset)
        .unwrap();
    bytes
}

fn rendered(src: &str, dst: &str) -> anyhow::Result<Prepared> {
    let mut p = Prepared::from_words(&["mv", src, dst])?;
    p.capture = Some(false); // 0x1502e81, unlike the copy caller
    Ok(p)
}

#[test]
fn generated_leaf_and_ascii_suffixes() {
    assert_eq!(read(0x439955), *b"\xc0\x01_\xc0\0");
    assert_eq!(read(0x456a60), [b' '; 16]);
    assert_eq!(read(0x454290), [b'_'; 16]);
    assert_eq!(read(0x44b7f0), *b"\x1cfu_write_string_to_file_tmp/\xc0\0");
    assert_eq!(read(0x465a0c), *b"mv");
    assert_eq!(read(0x468cca), [b' ']);
    let name = generated_name(0, 1, u32::MAX);
    assert_eq!(name, "1970-01-01_00:00:00.000000001_4294967295");
    let src = format!("/base/tmp/{STAGING_DIR}/{name}");
    // movabs r8, imm64 at 0x5c67122 (high) and 0x5c6712f (low).
    let hi = u64::from_le_bytes(read(0x5c67124 - 0x1000));
    let lo = u64::from_le_bytes(read(0x5c67131 - 0x1000));
    let mask = (u128::from(hi) << 64) | u128::from(lo);
    assert!(src.bytes().all(|b| mask >> b & 1 != 0));
    let mut plain = 0;
    for b in 1u8..128 {
        let dst = format!("d{}", char::from(b));
        let p = rendered(&src, &dst).unwrap();
        let unquoted = mask >> b & 1 != 0;
        assert_eq!(p.command == format!("mv {src} {dst}"), unquoted, "{b}");
        plain += usize::from(unquoted);
        assert!(!p.command.ends_with([')', ' ']));
        assert_eq!(
            p.statement("ignored").unwrap(),
            format!("({}) > /dev/null 2>&1", p.command)
        );
    }
    println!(
        "ASCII suffixes after d: {plain} plain, {} quoted, NUL tested separately",
        127 - plain
    );
}

#[test]
fn height_paths() {
    assert_eq!(read(0x43aa84), *b"\xc0\x01/\xc0\0");
    assert_eq!(read(0x7d2284), *b"cp_checkpoint_height");
    let name = generated_name(0, 0, 7);
    let src = format!("/base /tmp/{STAGING_DIR}/{name}");
    for home in ["/home ", "/home2>&1 "] {
        let dst = format!("{home}/{COPY_HEIGHT_FILE}");
        let p = rendered(&src, &dst).unwrap();
        let expected = format!(
            "mv '/base /tmp/fu_write_string_to_file_tmp/1970-01-01_00:00:00_7' '{home}/cp_checkpoint_height'"
        );
        assert_eq!(p.command, expected);
        let text = p.statement("unused").unwrap();
        if home == "/home " {
            assert_eq!(text, format!("({expected}) > /dev/null 2>&1"));
            // Counterfactual copy tag 2 selects a different template.
            let copy = Prepared::from_words(&["mv", &src, &dst]).unwrap();
            assert_ne!(copy.statement("unused").unwrap(), text);
        } else {
            assert_eq!(text, expected);
        }
        println!("{home:?} -> {text:?}");
    }
}

#[test]
fn move_text() {
    assert_eq!(read(0x45a0f0), *b"2>&1");
    assert_eq!(read(0x44e478), *b"\x01(\xc0\x12) > /dev/null 2>&1\0");
    for (src, dst, joined, passthrough) in [
        ("s", "d  ", "mv s 'd  '", false),
        ("s ", "O'Brien ", "mv 's ' \"O'Brien \"", false),
        ("s", " \t\u{2003}", "mv s", false),
        ("s", "(d)", "mv s '(d)'", false),
        ("s", "2>&1 ", "mv s '2>&1 '", true),
        ("s", "2>& 1", "mv s '2>& 1'", false),
        ("s2>", "&1", "mv 's2>' '&1'", false),
        ("/a2>&1/tmp/f", "d", "mv '/a2>&1/tmp/f' d", true),
        ("s", "O'Brien2>&1)", "mv s \"O'Brien2>&1)\"", true),
    ] {
        let p = rendered(src, dst).unwrap();
        assert_eq!(p.command, joined);
        let text = p.statement("ignored").unwrap();
        assert_eq!(matches!(text, Cow::Borrowed(_)), passthrough);
        if passthrough {
            assert_eq!(text, joined);
        } else {
            assert_eq!(text, format!("({joined}) > /dev/null 2>&1"));
        }
        println!("{src:?} {dst:?} -> {text:?}");
    }
}

#[test]
fn quote_error_vs_raw_runner_guard() {
    assert_eq!(read(0x1502e35 - 0x1000), [0xc6, 0x44, 0x24, 7, 0]);
    assert_eq!(
        read(0x1502e81 - 0x1000),
        [0xc6, 0x84, 0x24, 0xf8, 0, 0, 0, 0]
    );
    for (src, dst) in [("s\0", "d"), ("s", "2>&1\0"), ("s ", "\0 ")] {
        let e = rendered(src, dst).unwrap_err();
        assert!(matches!(
            e.downcast_ref::<shlex::QuoteError>(),
            Some(shlex::QuoteError::Nul)
        ));
        assert_eq!(e.to_string().as_bytes(), read::<45>(0x947209));
        println!("{src:?} {dst:?} -> {e}");
    }
    // These deliberately bypass the quoter to isolate the later guard.
    assert_eq!(read(0x43cad9), *b"\rinvalid cmd: \xc0\0");
    let mut p = rendered("s", "d").unwrap();
    for raw in ["(mv s d", "mv s d)"] {
        p.command = raw.into();
        assert_eq!(
            p.statement("ignored").unwrap_err().to_string(),
            format!("invalid cmd: {raw}")
        );
    }
    p.command = "(2>&1)".into();
    assert!(matches!(
        p.statement("ignored").unwrap(),
        Cow::Borrowed("(2>&1)")
    ));
}
