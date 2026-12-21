#![forbid(unsafe_code)]
//! Differential cross-check of all offline `#115`-emulated vectors in
//! `research/work-items/RE-009-i3910-block-reader-emulation-115/vectors.jsonl`
//! against `node115-archive-block`:
//! - `0x2698f40`: `BlockReader::point` / `block` (under `--features archive-index`)
//! - `0x26985d0`: `decode_stored` & `CheckedArchiveRow::decode`
//! - `0x2698760`: `ArchiveIndex::transaction` (`Table::read<EvmTxLookup>`) (under `--features archive-index`)
//! - `0x41d5d90`: `CheckedBlock::try_from` admission & header-number validation

use alloy_primitives::B256;
use node115_archive_block::{
    EvmBlockWire,
    checked::{CheckedArchiveRow, CheckedBlock},
    wire::ArchiveRow,
};
use std::collections::BTreeMap;
use std::path::PathBuf;

// ---- Minimal zero-dependency JSON value parser for vectors.jsonl ----

#[derive(Debug)]
enum Json {
    Null,
    Bool,
    Uint(u64),
    Str(String),
    Obj(BTreeMap<String, Json>),
}

impl Json {
    fn as_obj(&self) -> &BTreeMap<String, Json> {
        match self {
            Json::Obj(m) => m,
            other => panic!("expected JSON object, got {other:?}"),
        }
    }

    fn req_str(&self, key: &str) -> &str {
        match self.as_obj().get(key) {
            Some(Json::Str(s)) => s.as_str(),
            other => panic!("expected string at key {key:?}, got {other:?}"),
        }
    }

    #[cfg(feature = "archive-index")]
    fn opt_str(&self, key: &str) -> Option<&str> {
        match self.as_obj().get(key) {
            Some(Json::Str(s)) => Some(s.as_str()),
            None | Some(Json::Null) => None,
            other => panic!("expected optional string at key {key:?}, got {other:?}"),
        }
    }

    fn opt_u64(&self, key: &str) -> Option<u64> {
        match self.as_obj().get(key) {
            Some(Json::Uint(n)) => Some(*n),
            None | Some(Json::Null) => None,
            other => panic!("expected optional u64 at key {key:?}, got {other:?}"),
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> u8 {
        self.skip_ws();
        self.bytes[self.pos]
    }

    fn expect(&mut self, ch: u8) {
        self.skip_ws();
        assert_eq!(self.bytes[self.pos], ch, "expected {}", ch as char);
        self.pos += 1;
    }

    fn parse_str(&mut self) -> String {
        self.expect(b'"');
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return out,
                b'\\' => {
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                                .expect("unicode escape utf8");
                            self.pos += 4;
                            let code = u32::from_str_radix(hex, 16).expect("unicode escape hex");
                            out.push(char::from_u32(code).expect("valid scalar"));
                        }
                        other => panic!("unsupported JSON escape \\{}", other as char),
                    }
                }
                _ => {
                    // Preserve raw UTF-8 sequences cleanly.
                    let start = self.pos - 1;
                    while self.pos < self.bytes.len()
                        && self.bytes[self.pos] != b'"'
                        && self.bytes[self.pos] != b'\\'
                    {
                        self.pos += 1;
                    }
                    out.push_str(
                        std::str::from_utf8(&self.bytes[start..self.pos]).expect("utf8 chunk"),
                    );
                }
            }
        }
        panic!("unterminated JSON string")
    }

    fn parse_uint(&mut self) -> u64 {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .expect("ascii digits")
            .parse::<u64>()
            .expect("u64 literal")
    }

    fn parse_value(&mut self) -> Json {
        match self.peek() {
            b'{' => {
                self.pos += 1;
                let mut map = BTreeMap::new();
                if self.peek() == b'}' {
                    self.pos += 1;
                    return Json::Obj(map);
                }
                loop {
                    let key = self.parse_str();
                    self.expect(b':');
                    let val = self.parse_value();
                    map.insert(key, val);
                    match self.peek() {
                        b',' => self.pos += 1,
                        b'}' => {
                            self.pos += 1;
                            return Json::Obj(map);
                        }
                        other => panic!("unexpected byte in object: {}", other as char),
                    }
                }
            }
            b'"' => Json::Str(self.parse_str()),
            b'0'..=b'9' => Json::Uint(self.parse_uint()),
            b't' => {
                assert_eq!(&self.bytes[self.pos..self.pos + 4], b"true");
                self.pos += 4;
                Json::Bool
            }
            b'f' => {
                assert_eq!(&self.bytes[self.pos..self.pos + 5], b"false");
                self.pos += 5;
                Json::Bool
            }
            b'n' => {
                assert_eq!(&self.bytes[self.pos..self.pos + 4], b"null");
                self.pos += 4;
                Json::Null
            }
            other => panic!("unexpected JSON byte {}", other as char),
        }
    }
}

fn parse_json_line(line: &str) -> Json {
    let mut parser = JsonParser::new(line);
    let val = parser.parse_value();
    parser.skip_ws();
    assert_eq!(parser.pos, parser.bytes.len(), "trailing JSON bytes");
    val
}

fn hex_decode(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0, "odd hex length");
    let bytes = s.as_bytes();
    let nibble = |b: u8| match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        other => panic!("invalid hex byte {other:#x}"),
    };
    (0..bytes.len())
        .step_by(2)
        .map(|i| (nibble(bytes[i]) << 4) | nibble(bytes[i + 1]))
        .collect()
}

fn load_vectors() -> Vec<Json> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let path = manifest_dir
        .join("../../../research/work-items/RE-009-i3910-block-reader-emulation-115/vectors.jsonl");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    let rows: Vec<Json> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(parse_json_line)
        .collect();
    assert!(!rows.is_empty(), "vectors.jsonl must not be empty");
    rows
}

#[test]
fn decode_stored_and_checked_block_match_115_emulation() {
    let rows = load_vectors();
    let mut checked_stored = 0usize;
    let mut checked_admission = 0usize;

    for row in &rows {
        let case = &row.as_obj()["case"];
        let expected = &row.as_obj()["expected"];
        let kind = case.req_str("kind");
        if kind != "decode_stored" && kind != "checked_block" {
            continue;
        }
        let id = case.req_str("id");
        let payload = hex_decode(case.req_str("payload_hex"));

        if kind == "decode_stored" {
            checked_stored += 1;
        } else {
            checked_admission += 1;
        }

        match expected.req_str("status") {
            "ok" => {
                let decoded = CheckedArchiveRow::decode(&payload)
                    .unwrap_or_else(|e| panic!("{id}: expected Ok, got Err({e})"));
                let EvmBlockWire::Reth115(block) = decoded.block;
                assert_eq!(
                    Some(block.header().number),
                    expected.opt_u64("header_number"),
                    "{id}: header number mismatch"
                );
                let expected_hash =
                    B256::from_slice(&hex_decode(expected.req_str("block_hash_hex")));
                assert_eq!(block.hash(), expected_hash, "{id}: block hash mismatch");
                assert_eq!(
                    block.header().hash_slow(),
                    expected_hash,
                    "{id}: recomputed header hash mismatch"
                );
                assert_eq!(
                    Some(block.body().transactions.len() as u64),
                    expected.opt_u64("tx_count"),
                    "{id}: transaction count mismatch"
                );
                // Also verify direct CheckedBlock::try_from path via ArchiveRow wire decode.
                let wire = ArchiveRow::decode(&payload)
                    .unwrap_or_else(|e| panic!("{id}: ArchiveRow::decode failed: {e}"));
                let EvmBlockWire::Reth115(sealed) = wire.block;
                let direct = CheckedBlock::try_from(sealed)
                    .unwrap_or_else(|e| panic!("{id}: CheckedBlock::try_from failed: {e}"));
                assert_eq!(direct.hash(), expected_hash, "{id}: direct try_from hash");
            }
            "err" => {
                let err = CheckedArchiveRow::decode(&payload)
                    .expect_err(&format!("{id}: expected Err, got Ok"));
                let expected_msg = expected.req_str("error_message");
                let (expected_prefix, _b64) = expected_msg
                    .rsplit_once(": ")
                    .expect("formatted error has ': <base64>'");
                assert_eq!(
                    err.to_string(),
                    expected_prefix,
                    "{id}: decode error text diverged from #115"
                );
                if kind == "checked_block" {
                    let wire = ArchiveRow::decode(&payload)
                        .unwrap_or_else(|e| panic!("{id}: wire decode failed: {e}"));
                    let EvmBlockWire::Reth115(sealed) = wire.block;
                    let direct_err = CheckedBlock::try_from(sealed).expect_err(&format!(
                        "{id}: CheckedBlock::try_from unexpectedly accepted"
                    ));
                    assert_eq!(
                        direct_err, "EVM block hash mismatch",
                        "{id}: CheckedBlock::try_from error text mismatch"
                    );
                }
            }
            other => panic!("{id}: unexpected status {other}"),
        }
    }

    assert_eq!(checked_stored, 14, "expected 14 decode_stored vectors");
    assert_eq!(checked_admission, 23, "expected 23 checked_block vectors");
}

#[cfg(feature = "archive-index")]
#[test]
fn native_point_stored_and_tx_index_match_115_emulation() {
    use node115_archive_block::{
        index::{ArchiveIndex, EvmTxLookup},
        reader::InvalidBlockHeight,
        stored::{StoredDecodeError, decode_stored},
    };
    use node115_db::{db_hub::DbKind, rocks_db::RocksDbShard};
    use node115_rocksdb_checkpoint::OwnedHome;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    let rows = load_vectors();

    // 1. Exact decode_stored (0x26985d0) cross-check including full "{err}: {base64}" string & tag 4.
    let mut stored_total = 0usize;
    for row in &rows {
        let case = &row.as_obj()["case"];
        let expected = &row.as_obj()["expected"];
        let kind = case.req_str("kind");
        if kind != "decode_stored" && kind != "checked_block" {
            continue;
        }
        stored_total += 1;
        let id = case.req_str("id");
        let payload = hex_decode(case.req_str("payload_hex"));
        match expected.req_str("status") {
            "ok" => {
                let decoded = decode_stored(&payload)
                    .unwrap_or_else(|e| panic!("{id}: decode_stored failed: {e:?}"));
                let EvmBlockWire::Reth115(block) = decoded.block;
                assert_eq!(
                    Some(block.header().number),
                    expected.opt_u64("header_number"),
                    "{id}"
                );
                let expected_hash =
                    B256::from_slice(&hex_decode(expected.req_str("block_hash_hex")));
                assert_eq!(block.hash(), expected_hash, "{id}");
            }
            "err" => {
                let err = decode_stored(&payload)
                    .expect_err(&format!("{id}: decode_stored unexpectedly succeeded"));
                assert_eq!(
                    expected.opt_u64("error_tag"),
                    Some(4),
                    "{id}: expected tag 4"
                );
                assert_eq!(
                    err,
                    StoredDecodeError::Message(expected.req_str("error_message").to_owned()),
                    "{id}: exact StoredDecodeError::Message diverged from #115"
                );
            }
            other => panic!("{id}: unexpected status {other}"),
        }
    }
    assert_eq!(stored_total, 37);

    // 2. Native RocksDB-backed cross-check for BlockReader::point (0x2698f40) & ArchiveIndex::transaction (0x2698760).
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "re009-block-reader-emul-{}-{nonce}",
        std::process::id()
    ));
    fs::create_dir(&root).unwrap();
    let path = root.join("data").into_os_string().into_string().unwrap();
    let hub = OwnedHome::<false>::new(path).into_hub(Some(0));
    let db = hub.dbs[&RocksDbShard::Rpc].clone();
    let index = ArchiveIndex::new(&hub).expect("Rpc shard must exist");
    let reader = index.block_reader();

    let mut point_native_checked = 0usize;
    let mut tx_native_checked = 0usize;

    for row in &rows {
        let case = &row.as_obj()["case"];
        let expected = &row.as_obj()["expected"];
        let id = case.req_str("id");
        match case.req_str("kind") {
            "point" => {
                let prefix = hex_decode(case.req_str("prefix_hex"));
                let height = case.opt_u64("height").expect("point height");
                let expected_key = hex_decode(expected.req_str("queried_key_hex"));
                let mut reconstructed_key = prefix.clone();
                reconstructed_key.extend_from_slice(&height.to_be_bytes());
                assert_eq!(
                    reconstructed_key, expected_key,
                    "{id}: BE height key mismatch"
                );

                let db_outcome = case.opt_str("db_outcome").unwrap_or("some");
                if db_outcome == "err" {
                    assert_eq!(
                        expected.req_str("status"),
                        "none",
                        "{id}: DB error must return None"
                    );
                    continue;
                }
                if prefix != DbKind::EvmBlocks.prefix_bytes() {
                    // Non-Eb prefix exercises the empty-prefix concat path; cross-check payload decode.
                    let payload = hex_decode(case.req_str("payload_hex"));
                    let EvmBlockWire::Reth115(block) = decode_stored(&payload)
                        .unwrap_or_else(|e| panic!("{id}: decode_stored failed: {e:?}"))
                        .block;
                    assert_eq!(
                        Some(block.header().number),
                        expected.opt_u64("header_number"),
                        "{id}"
                    );
                    let expected_hash =
                        B256::from_slice(&hex_decode(expected.req_str("block_hash_hex")));
                    assert_eq!(block.hash(), expected_hash, "{id}");
                    continue;
                }
                point_native_checked += 1;
                let key = DbKind::EvmBlocks.prefixed_key(&height.to_be_bytes());
                assert_eq!(key, expected_key, "{id}: DbKind::EvmBlocks key mismatch");
                if db_outcome == "some" {
                    db.put(&key, hex_decode(case.req_str("payload_hex")))
                        .unwrap();
                } else {
                    let _ = db.delete(&key);
                }
                let got = reader.block(height);
                match expected.req_str("status") {
                    "some" => {
                        let EvmBlockWire::Reth115(block) = got
                            .unwrap_or_else(|e| panic!("{id}: BlockReader::block failed: {e}"))
                            .block;
                        assert_eq!(
                            Some(block.header().number),
                            expected.opt_u64("header_number"),
                            "{id}"
                        );
                        let expected_hash =
                            B256::from_slice(&hex_decode(expected.req_str("block_hash_hex")));
                        assert_eq!(block.hash(), expected_hash, "{id}");
                    }
                    "none" => {
                        assert_eq!(
                            got.unwrap_err(),
                            InvalidBlockHeight(height),
                            "{id}: expected InvalidBlockHeight"
                        );
                    }
                    other => panic!("{id}: unexpected point status {other}"),
                }
                let _ = db.delete(&key);
            }
            "tx_index" => {
                let prefix = hex_decode(case.req_str("prefix_hex"));
                let tx_hash_vec = hex_decode(case.req_str("tx_hash_hex"));
                let tx_hash: [u8; 32] = tx_hash_vec.try_into().expect("32-byte tx hash");
                let expected_key = hex_decode(expected.req_str("queried_key_hex"));
                let mut reconstructed_key = prefix.clone();
                reconstructed_key.extend_from_slice(&tx_hash);
                assert_eq!(reconstructed_key, expected_key, "{id}: tx key mismatch");

                let db_outcome = case.opt_str("db_outcome").unwrap_or("some");
                if db_outcome == "err" {
                    assert_eq!(
                        expected.req_str("status"),
                        "none",
                        "{id}: DB error must return None"
                    );
                    continue;
                }
                if prefix != DbKind::EvmTxs.prefix_bytes() {
                    // Non-Et prefix exercises the empty-prefix concat path; cross-check EvmTxLookup decode.
                    let payload = hex_decode(case.req_str("payload_hex"));
                    let mut de = rmp_serde::Deserializer::from_read_ref(&payload);
                    de.set_max_depth(32);
                    let got: EvmTxLookup = serde::Deserialize::deserialize(&mut de)
                        .unwrap_or_else(|e| panic!("{id}: EvmTxLookup decode failed: {e}"));
                    assert_eq!(
                        got,
                        EvmTxLookup {
                            block_number: expected.opt_u64("block_number").unwrap(),
                            index: expected.opt_u64("index").unwrap(),
                        },
                        "{id}"
                    );
                    continue;
                }
                tx_native_checked += 1;
                let key = DbKind::EvmTxs.prefixed_key(&tx_hash);
                assert_eq!(key, expected_key, "{id}: DbKind::EvmTxs key mismatch");
                if db_outcome == "some" {
                    db.put(&key, hex_decode(case.req_str("payload_hex")))
                        .unwrap();
                } else {
                    let _ = db.delete(&key);
                }
                let got = index.transaction(&tx_hash);
                match expected.req_str("status") {
                    "some" => {
                        assert_eq!(
                            got,
                            Some(EvmTxLookup {
                                block_number: expected.opt_u64("block_number").unwrap(),
                                index: expected.opt_u64("index").unwrap(),
                            }),
                            "{id}: ArchiveIndex::transaction mismatch"
                        );
                    }
                    "none" => {
                        assert_eq!(
                            got, None,
                            "{id}: expected None from ArchiveIndex::transaction"
                        );
                    }
                    other => panic!("{id}: unexpected tx_index status {other}"),
                }
                let _ = db.delete(&key);
            }
            _ => {}
        }
    }

    assert_eq!(
        point_native_checked, 7,
        "expected 7 Eb point vectors tested on RocksDB"
    );
    assert_eq!(
        tx_native_checked, 19,
        "expected 19 Et tx_index vectors tested on RocksDB"
    );

    drop(reader);
    drop(index);
    drop(db);
    drop(hub);
    fs::remove_dir_all(&root).unwrap();
}
