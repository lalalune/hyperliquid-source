#![allow(dead_code)]
#[path = "../../../../src/node115-date-time-display/src/ack_batch.rs"]
mod ack_batch;
#[path = "../../../../src/node115-date-time-display/src/ack_codec.rs"]
mod ack_codec;
#[path = "../../../../src/node115-date-time-display/src/ack_document.rs"]
mod ack_document;
#[path = "../../../../src/node115-date-time-display/src/bug_ack.rs"]
mod bug_ack;
#[allow(unused_attributes)]
#[path = "../../../../src/node115-date-time-display/src/token_stamp.rs"]
mod token_stamp;
use ack_codec::{DecodeError, decode_ignore_file};
use node115_base::{runtime_utils::TrackedFile, time::from_unix_millis};
use std::{
    path::Path,
    time::{Duration, UNIX_EPOCH},
};

fn main() {
    let text = Path::new("file_mod_time_tracker/crit_msg_ignore.json");
    let binary = text.with_extension("rMp");
    let json = br#"[{"required_matches":["a","b"],"until":"2024-02-29T00:00:00"}]"#;
    let seq = b"\x91\x92\xb32024-02-29T00:00:00\x92\xa1a\xa1b";
    let map = b"\x91\x82\xb0required_matches\x92\xa1a\xa1b\xa5until\xb32024-02-29T00:00:00";
    let expected = decode_ignore_file(text, json).unwrap();
    assert_eq!(expected.len(), 1);
    assert_eq!(
        expected[0].until.0,
        fixed_items::parse("2024-02-29T00:00:00").unwrap()
    );
    assert_eq!(expected[0].required_matches, ["a", "b"]);
    assert_eq!(
        decode_ignore_file(text, br#"[["2024-02-29T00:00:00",["a","b"]]]"#).unwrap(),
        expected
    );
    let mut cuts = 0;
    for input in [&seq[..], &map[..]] {
        assert_eq!(decode_ignore_file(&binary, input).unwrap(), expected);
        for end in 0..input.len() {
            assert!(matches!(
                decode_ignore_file(&binary, &input[..end]),
                Err(DecodeError::Binary(_))
            ));
            cuts += 1;
        }
        for tail in 0..=255 {
            assert_eq!(
                decode_ignore_file(&binary, &[input, &[tail]].concat()).unwrap(),
                expected
            );
        }
    }
    println!(
        "JSON and MessagePack maps and pairs agree, {cuts} binary truncations rejected, 512 binary tails ignored"
    );
    for path in ["a.rmp.json", ".rmp", "a", "a.rmp."] {
        assert_eq!(decode_ignore_file(Path::new(path), json).unwrap(), expected);
    }
    assert!(matches!(
        decode_ignore_file(text, seq),
        Err(DecodeError::Text(_))
    ));
    assert!(matches!(
        decode_ignore_file(&binary, json),
        Err(DecodeError::Binary(_))
    ));
    assert!(matches!(
        decode_ignore_file(text, b"[]x"),
        Err(DecodeError::Json(_))
    ));
    for input in [
        &b"\x91\x81\xa5until\xb32024-02-29T00:00:00"[..],
        b"\x91\x83\xa5until\xb32024-02-29T00:00:00\xb0required_matches\x90\xb0required_matches\x90",
        b"\x91\x92\xb32024-02-30T00:00:00\x90",
        b"\x91\x92\xb32024-02-29T00:00:00\x91\x01",
        b"\x91\x93\xb32024-02-29T00:00:00\x90\x00",
        b"\x91\x92\x90\xb32024-02-29T00:00:00",
    ] {
        let Err(DecodeError::Binary(error)) = decode_ignore_file(&binary, input) else {
            panic!("accepted invalid record")
        };
        println!("rejected {error}");
    }

    for n in [29, 30] {
        let mut nested = b"\x91\x83".to_vec();
        nested.extend_from_slice(&map[2..]);
        nested.extend_from_slice(b"\xa1x");
        nested.extend(std::iter::repeat_n(0x91, n));
        nested.push(0xc0);
        let result = decode_ignore_file(&binary, &nested);
        if n == 29 {
            assert_eq!(result.unwrap(), expected);
        } else {
            assert!(matches!(
                result,
                Err(DecodeError::Binary(
                    rmp_serde::decode::Error::DepthLimitExceeded
                ))
            ));
        }
    }
    println!("unknown map value at depth 31 skipped, depth 32 rejected");

    let dir = Path::new(&std::env::args().nth(1).unwrap()).join("file_mod_time_tracker");
    std::fs::create_dir_all(&dir).unwrap();
    for (name, valid, bad) in [
        (
            "crit_msg_ignore.json",
            &json[..],
            &b"[[\"2024-02-29T00:00:00\",[]],{}]"[..],
        ),
        (
            "crit_msg_ignore.rMp",
            &map[..],
            &b"\x92\x92\xb32024-02-29T00:00:00\x90\x80"[..],
        ),
    ] {
        let path = dir.join(name);
        let mut tracker = TrackedFile::new(path.to_str().unwrap().to_owned(), vec![], 5.0).unwrap();
        let load = |p: &str| {
            Ok(decode_ignore_file(Path::new(p), &std::fs::read(p)?)
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?)
        };
        let set = |bytes: &[u8], sec| {
            std::fs::write(&path, bytes).unwrap();
            std::fs::File::open(&path)
                .unwrap()
                .set_modified(UNIX_EPOCH + Duration::from_secs(sec))
                .unwrap();
        };
        set(valid, 20);
        assert!(tracker.reload_if_changed(&from_unix_millis(0).unwrap(), load, |_| unreachable!()));
        set(bad, 21);
        assert!(!tracker.reload_if_changed(&from_unix_millis(5001).unwrap(), load, |_| {}));
        assert!(tracker.last_error().is_some());
        assert_eq!(tracker.value(|_| {}), &expected);
        set(
            if name.ends_with(".json") {
                b"[]"
            } else {
                b"\x90"
            },
            21,
        );
        assert!(tracker.reload_if_changed(
            &from_unix_millis(10002).unwrap(),
            load,
            |_| unreachable!()
        ));
        assert!(tracker.value(|_| unreachable!()).is_empty());
        std::fs::remove_file(path).unwrap();
        println!("{name} loaded, bad second rule retained cache, same-mtime repair loaded");
    }
}
