use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use node115_abci::lt_hash::{LtHash, LtHashes};
use node115_abci::state::{AbciCheckpointBundle, CheckpointBundleError};

fn lane(seed: u8, n_elements: u64, n_bytes: u64) -> LtHash {
    LtHash {
        hash: std::array::from_fn(|index| (index as u8).wrapping_add(seed)),
        n_elements,
        n_bytes,
    }
}

fn json_lane(value: &LtHash) -> String {
    let bytes = value.hash.iter().map(u8::to_string).collect::<Vec<_>>();
    format!(
        "{{\"n_elements\": {}, \"n_bytes\": {}, \"hash\": [{}]}}",
        value.n_elements,
        value.n_bytes,
        bytes.join(", "),
    )
}

#[test]
fn checkpoint_bundle_loads_native_byte_arrays_alongside_legacy_hex() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let checkpoint =
        std::env::temp_dir().join(format!("hl-sidecar-{}-{nanos}", std::process::id()));
    let bundle = AbciCheckpointBundle {
        height: 10_000,
        round: 901,
        hardfork_version: 115,
        hardfork_height: None,
        lt_hashes: LtHashes {
            accounts_hash: lane(0, 0, 1),
            contracts_hash: lane(37, 2, 3),
            storage_hash: lane(255, u64::MAX, 5),
        },
    };
    bundle.save_to_checkpoint_dir(&checkpoint).unwrap();
    assert_eq!(
        AbciCheckpointBundle::load_from_checkpoint_dir(&checkpoint, 115).unwrap(),
        bundle
    );

    let sidecar = checkpoint.join("lt_hashes.json");
    let named = format!(
        "{{\"accounts_hash\": {},\n\"contracts_hash\": {},\n\"storage_hash\": {}}}\n",
        json_lane(&bundle.lt_hashes.accounts_hash),
        json_lane(&bundle.lt_hashes.contracts_hash),
        json_lane(&bundle.lt_hashes.storage_hash),
    );
    fs::write(&sidecar, &named).unwrap();
    let native = AbciCheckpointBundle::load_from_checkpoint_dir(&checkpoint, 115);
    for replacement in ["", "256", "00"] {
        fs::write(
            &sidecar,
            named.replacen("[0, ", &format!("[{replacement}, "), 1),
        )
        .unwrap();
        assert!(matches!(
            AbciCheckpointBundle::load_from_checkpoint_dir(&checkpoint, 115),
            Err(CheckpointBundleError::CorruptPayload("accounts_hash")),
        ));
    }
    for malformed_prefix in ["[", "[0, 0, "] {
        fs::write(&sidecar, named.replacen("[0, ", malformed_prefix, 1)).unwrap();
        assert!(matches!(
            AbciCheckpointBundle::load_from_checkpoint_dir(&checkpoint, 115),
            Err(CheckpointBundleError::CorruptPayload("accounts_hash")),
        ));
    }
    fs::remove_dir_all(&checkpoint).unwrap();
    assert_eq!(
        native.expect("must load native decimal-array sidecar"),
        bundle
    );
}

#[test]
fn checkpoint_bundle_loads_quoted_bytes_at_decoded_width() {
    let dir = std::env::temp_dir().join(format!("hl-quoted-hash-{}", std::process::id()));
    let mut bundle = AbciCheckpointBundle {
        height: 17,
        round: 31,
        hardfork_version: 115,
        hardfork_height: None,
        lt_hashes: LtHashes {
            accounts_hash: lane(3, 9, 71),
            contracts_hash: lane(4, 8, 72),
            storage_hash: lane(5, 7, 73),
        },
    };
    bundle.save_to_checkpoint_dir(&dir).unwrap();
    let path = dir.join("lt_hashes.json");
    let original = fs::read_to_string(&path).unwrap();
    // Mix a native string, the local legacy hex spelling and a decimal array.
    let start = original.find("\"accounts_hash\":").unwrap();
    let end = original.find(",\"contracts_hash\":").unwrap();
    let mut suffix = original[end..].to_owned();
    let storage = suffix.find("\"storage_hash\":").unwrap();
    suffix.truncate(storage);
    suffix.push_str(&format!(
        "\"storage_hash\":{}}}",
        json_lane(&bundle.lt_hashes.storage_hash)
    ));
    let prefix = format!("{}\"accounts_hash\":{{\"hash\":\"", &original[..start]);
    // A literal brace, raw non-UTF-8, a control byte, surrogate sequences,
    // escaped quotes, and a field-like substring all belong to the hash.
    let mut wire = b"0x}\xff\x01".to_vec();
    wire.extend_from_slice(br#"\uD800\u0041\uDC00\uD801\uD802\uDC03\n\"n_bytes\":999\u0000"#);
    let mut expected =
        b"0x}\xff\x01\xed\xa0\x80A\xed\xb0\x80\xed\xa0\x81\xf0\x90\xa0\x83\n\"n_bytes\":999\0"
            .to_vec();
    wire.extend(std::iter::repeat_n(b'Z', 2048 - expected.len()));
    expected.resize(2048, b'Z');
    bundle
        .lt_hashes
        .accounts_hash
        .hash
        .copy_from_slice(&expected);
    let write = |payload: &[u8]| {
        let mut data = prefix.as_bytes().to_vec();
        data.extend_from_slice(payload);
        data.extend_from_slice(b"\",\"n_bytes\":71,\"n_elements\":9}");
        data.extend_from_slice(suffix.as_bytes());
        fs::write(&path, data).unwrap();
    };
    write(&wire);
    let restored = AbciCheckpointBundle::load_from_checkpoint_dir(&dir, 115);
    assert_eq!(restored.unwrap(), bundle);
    for bad in [
        &wire[1..],
        &[wire.as_slice(), b"x"].concat(),
        br#"bad\uXXFF"#,
        br#"bad\q"#,
    ] {
        write(bad);
        assert!(matches!(
            AbciCheckpointBundle::load_from_checkpoint_dir(&dir, 115),
            Err(CheckpointBundleError::CorruptPayload("accounts_hash"))
        ));
    }
    fs::remove_dir_all(dir).unwrap();
}
