use node115_abci::lt_hash::{LT_HASH_BYTES, LtHashes};
use node115_checkpoint_hash::cache::{decode, encode, load_or_rebuild, read_sidecar};
use std::io;
use std::sync::mpsc;
use std::time::Duration;

fn document(first: &str) -> String {
    let empty = "a".repeat(LT_HASH_BYTES);
    format!(r#"[{first},[3,4,"{empty}"],[5,6,"{empty}"]]"#)
}

fn quoted(s: &str) -> String {
    document(&format!(r#"[1,2,"{s}"]"#))
}

fn compact(hashes: &LtHashes) -> Vec<u8> {
    let mut bytes = Vec::new();
    hashes.write_native_checkpoint_sidecar(&mut bytes).unwrap();
    bytes
}

#[test]
fn named_and_positional_forms_and_all_tail_bytes() {
    let mut value = LtHashes::new();
    value.accounts_hash.n_elements = u64::MAX;
    value.accounts_hash.n_bytes = u64::MAX - 1;
    value.accounts_hash.hash = std::array::from_fn(|i| i as u8);
    value.contracts_hash.hash.fill(0xff);
    value.storage_hash.hash.fill(0x82);
    assert_eq!(decode(&compact(&value)).unwrap(), value);
    let mut bytes = quoted(&"x".repeat(LT_HASH_BYTES)).into_bytes();
    let parsed = decode(&bytes).unwrap();
    assert_eq!(parsed.accounts_hash.hash, [b'x'; LT_HASH_BYTES]);
    assert_eq!(parsed.contracts_hash.n_elements, 3);
    assert_eq!(parsed.storage_hash.n_bytes, 6);
    for b in u8::MIN..=u8::MAX {
        bytes.push(b);
        assert_eq!(decode(&bytes).is_ok(), matches!(b, 9 | 10 | 13 | 32), "{b}");
        bytes.pop();
    }
}

#[test]
fn byte_string_counts_decoded_bytes_without_hex_conversion() {
    let mut s = "x".repeat(LT_HASH_BYTES - 4);
    s.push_str(r#"\\\"\u00e9"#);
    let parsed = decode(quoted(&s).as_bytes()).unwrap();
    assert_eq!(
        &parsed.accounts_hash.hash[LT_HASH_BYTES - 4..],
        b"\\\"\xc3\xa9"
    );
    for length in [0, LT_HASH_BYTES - 1, LT_HASH_BYTES + 1, LT_HASH_BYTES * 2] {
        assert!(decode(quoted(&"0".repeat(length)).as_bytes()).is_err());
    }
    let mut raw = quoted(&"x".repeat(LT_HASH_BYTES)).into_bytes();
    let start = raw.iter().position(|b| *b == b'x').unwrap();
    raw[start] = 0xff;
    assert!(decode(&raw).is_err());
    raw[start] = b'x';
    raw[start + 1] = 0;
    let parsed = decode(&raw).unwrap();
    assert_eq!(parsed.accounts_hash.hash[..2], [b'x', 0]);
}

#[test]
fn record_width_integer_ranges_and_container_boundaries() {
    let head = "0,".repeat(LT_HASH_BYTES - 1);
    let array = |last: &str| document(&format!("[0,0,[{head}{last}]]"));
    assert_eq!(
        decode(array("255").as_bytes()).unwrap().accounts_hash.hash[LT_HASH_BYTES - 1],
        255
    );
    for bad in [
        "256", "-1", "-0", "1.0", "1e0", "null", "false", "\"1\"", "", "0,1",
    ] {
        assert!(decode(array(bad).as_bytes()).is_err(), "{bad}");
    }
    let short = head.trim_end_matches(',');
    let payload = format!("[{head}1]");
    for bad in [
        format!("[0,0,[{short}]]"),
        format!("[0,0,{payload},0]"),
        format!("[0,{payload}]"),
        format!("[18446744073709551616,0,{payload}]"),
        format!("[0,-1,{payload}]"),
        format!("[0,0.0,{payload}]"),
    ] {
        assert!(decode(document(&bad).as_bytes()).is_err());
    }
    let val = format!("[0,0,{payload}]");
    for bad in [
        format!("[{val},{val}]"),
        format!("[{val},{val},{val},{val}]"),
    ] {
        assert!(decode(bad.as_bytes()).is_err());
    }
}

#[test]
fn duplicate_missing_and_unknown_fields() {
    let r = format!(r#"[1,2,"{}"]"#, "a".repeat(LT_HASH_BYTES));
    let named = format!(
        r#"{{"storage_hash":{r},"accounts_hash":{r},"contracts_hash":{r},"future":[{{"x":0}}]}}"#
    );
    let expected = decode(named.as_bytes()).unwrap();
    let canonical = String::from_utf8(compact(&expected)).unwrap();
    for field in [
        "accounts_hash",
        "contracts_hash",
        "storage_hash",
        "n_elements",
        "n_bytes",
        "hash",
    ] {
        let key = format!(r#""{field}":"#);
        let missing = canonical.replacen(&key, "\"other\":", 1);
        assert!(
            decode(missing.as_bytes())
                .unwrap_err()
                .to_string()
                .contains(&format!("missing field `{field}`"))
        );
        let duplicate = canonical.replacen(
            &key,
            &format!(
                "{key}{},{key}",
                match field {
                    "hash" => format!(r#""{}""#, "b".repeat(LT_HASH_BYTES)),
                    "n_bytes" | "n_elements" => "4".to_string(),
                    _ => r.clone(),
                },
            ),
            1,
        );
        assert!(
            decode(duplicate.as_bytes())
                .unwrap_err()
                .to_string()
                .contains(&format!("duplicate field `{field}`"))
        );
    }
}

#[test]
fn select_then_save_and_preserve_failure_order() {
    let mut stale = LtHashes::new();
    stale.accounts_hash.n_bytes = 99;
    let bytes = compact(&stale);
    let (selected, save) = load_or_rebuild::<()>(
        Ok(&bytes),
        || panic!("warm scan"),
        |output| {
            assert_eq!(output, encode(&stale).unwrap());
            Err(io::ErrorKind::WriteZero.into())
        },
    )
    .unwrap();
    assert_eq!(selected, stale);
    assert_eq!(save.unwrap_err().kind(), io::ErrorKind::WriteZero);
    for input in [
        Err(io::ErrorKind::NotFound.into()),
        Ok(&bytes[..bytes.len() - 1]),
    ] {
        let (selected, saved) = load_or_rebuild::<()>(
            input,
            || Ok(LtHashes::new()),
            |output| {
                assert_eq!(output, encode(&LtHashes::new()).unwrap());
                Ok(())
            },
        )
        .unwrap();
        saved.unwrap();
        assert_eq!(selected, LtHashes::new());
    }
    let failed = load_or_rebuild(
        Ok(b""),
        || Err("iterator"),
        |_| panic!("saved incomplete hashes"),
    );
    assert_eq!(failed.unwrap_err(), "iterator");
}

#[test]
fn native_indentation_decimal_bytes_and_no_final_newline() {
    let mut hashes = LtHashes::new();
    hashes.accounts_hash.n_elements = 13;
    hashes.contracts_hash.n_bytes = u64::MAX;
    hashes.storage_hash.hash = std::array::from_fn(|i| i as u8);
    let expected = [
        ("accounts_hash", &hashes.accounts_hash),
        ("contracts_hash", &hashes.contracts_hash),
        ("storage_hash", &hashes.storage_hash),
    ]
    .map(|(key, record)| {
        let values = record
            .hash
            .iter()
            .map(|x| format!("      {x}"))
            .collect::<Vec<_>>()
            .join(",\n");
        format!(
            r#"  "{key}": {{
    "n_elements": {},
    "n_bytes": {},
    "hash": [
{values}
    ]
  }}"#,
            record.n_elements, record.n_bytes
        )
    });
    let json = encode(&hashes).unwrap();
    assert_eq!(json, format!("{{\n{}\n}}", expected.join(",\n")).as_bytes());
    assert_eq!(decode(&json).unwrap(), hashes);
}

// 0x422e76e tests lt_hashes.json with is_file before reading it, so a directory
// at that path is a "missing file" and all three hashes are rebuilt
// (research/work-items/RE-009-node115-restore-mode1-admission). The callers of
// this model read the path instead. Reading a directory fails, which reaches the
// same rebuild. The save is still attempted, and its failure only reports.
#[test]
fn directory_at_lt_hashes_json_is_rebuilt() {
    let parent = std::env::temp_dir().join(format!("hl115-lt-hashes-dir-{}", std::process::id()));
    let path = parent.join("lt_hashes.json");
    std::fs::create_dir_all(&path).unwrap();
    assert!(!path.is_file());
    let input = std::fs::read(&path);
    assert_eq!(
        input.as_ref().unwrap_err().kind(),
        io::ErrorKind::IsADirectory
    );
    let mut rebuilds = 0;
    let (selected, saved) = load_or_rebuild::<()>(
        input.as_deref().map_err(|e| io::Error::from(e.kind())),
        || {
            rebuilds += 1;
            Ok(LtHashes::new())
        },
        |bytes| {
            assert_eq!(bytes, encode(&LtHashes::new()).unwrap());
            std::fs::write(&path, bytes)
        },
    )
    .unwrap();
    assert_eq!((rebuilds, selected), (1, LtHashes::new()));
    assert_eq!(saved.unwrap_err().kind(), io::ErrorKind::IsADirectory);
    assert!(path.is_dir());
    std::fs::remove_dir_all(&parent).unwrap();
}

fn sidecar_dir(tag: &str) -> String {
    let dir = std::env::temp_dir().join(format!("hl115-sidecar-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.into_os_string().into_string().unwrap()
}

// is_file (0x1500d20, at 0x422e76e) runs before any open, so a FIFO is a
// "missing file" (template 0x446b15) and the loader rebuilds. A plain read
// would wait for a writer; the timeout turns that into a failure.
#[test]
fn fifo_at_lt_hashes_json_is_missing_without_blocking() {
    let dir = sidecar_dir("fifo");
    let path = format!("{dir}/lt_hashes.json");
    let made = std::process::Command::new("mkfifo").arg(&path).status();
    assert!(made.unwrap().success());
    let (sent, received) = mpsc::channel();
    let probe = dir.clone();
    std::thread::spawn(move || sent.send(read_sidecar(&probe)).unwrap());
    let read = received
        .recv_timeout(Duration::from_secs(10))
        .expect("read_sidecar opened the FIFO");
    let message = read.unwrap_err();
    assert_eq!(message, format!("missing file: {path}"));
    let mut rebuilds = 0;
    let (selected, saved) = load_or_rebuild::<()>(
        Err(io::Error::other(message)),
        || {
            rebuilds += 1;
            Ok(LtHashes::new())
        },
        |bytes| {
            assert_eq!(bytes, encode(&LtHashes::new()).unwrap());
            Ok(())
        },
    )
    .unwrap();
    saved.unwrap();
    assert_eq!((rebuilds, selected), (1, LtHashes::new()));
    std::fs::remove_dir_all(&dir).unwrap();
}

// read_to_string fails on invalid UTF-8 before the JSON reader (template
// 0x43aa89). The path precedes the I/O error.
#[test]
fn invalid_utf8_sidecar_reports_read_to_string() {
    let dir = sidecar_dir("utf8");
    let path = format!("{dir}/lt_hashes.json");
    let mut bytes = quoted(&"a".repeat(LT_HASH_BYTES)).into_bytes();
    let at = bytes.len() - 10;
    assert_eq!(&bytes[at..], b"aaaaaaa\"]]");
    bytes[at] = 0xff;
    std::fs::write(&path, &bytes).unwrap();
    let error = std::fs::read_to_string(&path).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    let expected = format!("read_to_string: {path}: {error}");
    assert_eq!(read_sidecar(&dir).unwrap_err(), expected);
    std::fs::remove_dir_all(&dir).unwrap();
}

// Valid UTF-8 reaches serde_json::from_str, whose error follows the path
// (template 0x434554). A complete document decodes as decode() does.
#[test]
fn invalid_json_sidecar_reports_from_str() {
    let dir = sidecar_dir("json");
    let path = format!("{dir}/lt_hashes.json");
    let good = quoted(&"a".repeat(LT_HASH_BYTES));
    for text in [
        good[..good.len() - 1].to_owned(),
        format!("{good} 0"),
        "{}".into(),
    ] {
        std::fs::write(&path, &text).unwrap();
        let error = decode(text.as_bytes()).unwrap_err();
        let expected = format!("serde_json::from_str: {path}: {error}");
        assert_eq!(read_sidecar(&dir).unwrap_err(), expected);
    }
    std::fs::write(&path, &good).unwrap();
    assert_eq!(read_sidecar(&dir), Ok(decode(good.as_bytes()).unwrap()));
    std::fs::remove_dir_all(&dir).unwrap();
}
