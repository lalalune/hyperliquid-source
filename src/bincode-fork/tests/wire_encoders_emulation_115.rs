//! Byte-for-byte cross-check of pure-Rust `bincode_fork` (`batch`, `selector`, `forward`)
//! against all offline `#115` `tools/x86_115.py` emulated vectors in
//! `research/work-items/RE-005-i3907-wire-encoders-emulation-115/vectors.jsonl`.
//!
//! Covers all 4 target `#115` FDEs:
//! - `0x5823210` two-pass `batch::encode` wrapper (`src/batch.rs`)
//! - `0x581d360` 9-variant `batch::Entry::encode` writer (`src/batch.rs`)
//! - `0x58235d0` specialized `SelectorFrame` encoder (`src/selector.rs`)
//! - `0x581f160` 7-variant `ForwardFrame` writer (`src/forward.rs`)
//!
//! Zero external crates: uses a small strict JSONL parser in pure `std`.

use std::collections::BTreeMap;
use std::sync::Arc;

use bincode_fork::batch::{self, Entry};
use bincode_fork::de::{
    BlockHeaderWire, BlockParentWire, BlockSignature, BlockWire, ClientWire, CommitProofWire,
    QuorumWire, TimeoutWire,
};
use bincode_fork::enc::encode_to_vec_sized;
use bincode_fork::forward::{Body, ForwardFrame, SnapshotWire, StatusWire};
use bincode_fork::selector::SelectorFrame;
use bincode_fork::{
    Encode, EncodeError, EncoderImpl, SizeWriter, VecWriter, decode_from_slice, encode_into_slice,
    standard,
};
use node115_attachment_reader::Attachment;

const VECTORS_JSONL: &str = include_str!(
    "../../../research/work-items/RE-005-i3907-wire-encoders-emulation-115/vectors.jsonl"
);

#[derive(Debug, Clone)]
enum JsonVal {
    Null,
    Int(i128),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    fn as_obj(&self) -> &BTreeMap<String, JsonVal> {
        match self {
            JsonVal::Obj(m) => m,
            other => panic!("expected object, got {other:?}"),
        }
    }

    fn as_str(&self) -> &str {
        match self {
            JsonVal::Str(s) => s,
            other => panic!("expected string, got {other:?}"),
        }
    }

    fn as_u64(&self) -> u64 {
        match self {
            JsonVal::Int(v) => u64::try_from(*v).expect("expected u64"),
            other => panic!("expected u64, got {other:?}"),
        }
    }

    fn as_i64(&self) -> i64 {
        match self {
            JsonVal::Int(v) => i64::try_from(*v).expect("expected i64"),
            other => panic!("expected i64, got {other:?}"),
        }
    }

    fn as_arr(&self) -> &[JsonVal] {
        match self {
            JsonVal::Arr(v) => v,
            other => panic!("expected array, got {other:?}"),
        }
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            bytes: s.as_bytes(),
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

    fn peek(&self) -> u8 {
        self.bytes[self.pos]
    }

    fn expect(&mut self, ch: u8) {
        self.skip_ws();
        assert_eq!(self.bytes[self.pos], ch, "at byte {}", self.pos);
        self.pos += 1;
    }

    fn parse_val(&mut self) -> JsonVal {
        self.skip_ws();
        match self.peek() {
            b'{' => self.parse_obj(),
            b'[' => self.parse_arr(),
            b'"' => JsonVal::Str(self.parse_str()),
            b'n' => {
                assert_eq!(&self.bytes[self.pos..self.pos + 4], b"null");
                self.pos += 4;
                JsonVal::Null
            }
            b'-' | b'0'..=b'9' => JsonVal::Int(self.parse_i128()),
            other => panic!("unexpected byte 0x{other:02x} at {}", self.pos),
        }
    }

    fn parse_obj(&mut self) -> JsonVal {
        self.expect(b'{');
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == b'}' {
            self.pos += 1;
            return JsonVal::Obj(map);
        }
        loop {
            self.skip_ws();
            let k = self.parse_str();
            self.expect(b':');
            let v = self.parse_val();
            map.insert(k, v);
            self.skip_ws();
            if self.peek() == b',' {
                self.pos += 1;
            } else {
                self.expect(b'}');
                break;
            }
        }
        JsonVal::Obj(map)
    }

    fn parse_arr(&mut self) -> JsonVal {
        self.expect(b'[');
        let mut out = Vec::new();
        self.skip_ws();
        if self.peek() == b']' {
            self.pos += 1;
            return JsonVal::Arr(out);
        }
        loop {
            out.push(self.parse_val());
            self.skip_ws();
            if self.peek() == b',' {
                self.pos += 1;
            } else {
                self.expect(b']');
                break;
            }
        }
        JsonVal::Arr(out)
    }

    fn parse_str(&mut self) -> String {
        self.expect(b'"');
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return out;
            }
            if b == b'\\' {
                let esc = self.bytes[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    other => panic!("unsupported escape 0x{other:02x}"),
                }
            } else {
                assert!(b < 0x80, "non-ASCII raw byte in JSON string");
                out.push(b as char);
            }
        }
        panic!("unterminated JSON string");
    }

    fn parse_i128(&mut self) -> i128 {
        let start = self.pos;
        if self.bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .expect("ascii integer")
            .parse::<i128>()
            .expect("valid i128")
    }
}

fn decode_hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0, "odd hex length");
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().chunks_exact(2) {
        out.push((hex_nibble(pair[0]) << 4) | hex_nibble(pair[1]));
    }
    out
}

fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        other => panic!("invalid hex char 0x{other:02x}"),
    }
}

fn decode_fixed<const N: usize>(s: &str) -> [u8; N] {
    let raw = decode_hex(s);
    assert_eq!(raw.len(), N, "expected {N} bytes");
    let mut out = [0u8; N];
    out.copy_from_slice(&raw);
    out
}

fn parse_sig(v: &JsonVal) -> BlockSignature {
    let m = v.as_obj();
    let limbs_arr = m["limbs"].as_arr();
    assert_eq!(limbs_arr.len(), 8);
    let mut limbs = [0u64; 8];
    for (dst, src) in limbs.iter_mut().zip(limbs_arr) {
        *dst = src.as_u64();
    }
    BlockSignature {
        limbs,
        recovery: m["recovery"].as_u64() as u8,
    }
}

fn parse_quorum(v: &JsonVal) -> QuorumWire {
    let m = v.as_obj();
    let fields_arr = m["fields"].as_arr();
    assert_eq!(fields_arr.len(), 5);
    let mut fields = [0u64; 5];
    for (dst, src) in fields.iter_mut().zip(fields_arr) {
        *dst = src.as_u64();
    }
    let votes = m["votes"]
        .as_arr()
        .iter()
        .map(|row| {
            let rm = row.as_obj();
            (decode_fixed::<20>(rm["signer"].as_str()), parse_sig(&rm["sig"]))
        })
        .collect();
    QuorumWire {
        fields,
        hash: decode_fixed::<32>(m["hash"].as_str()),
        votes,
    }
}

fn parse_timeout(v: &JsonVal) -> TimeoutWire {
    let m = v.as_obj();
    let votes = m["votes"]
        .as_arr()
        .iter()
        .map(|row| {
            let rm = row.as_obj();
            (
                decode_fixed::<20>(rm["signer"].as_str()),
                rm["value"].as_u64(),
                parse_sig(&rm["sig"]),
            )
        })
        .collect();
    TimeoutWire {
        field: m["field"].as_u64(),
        quorum: parse_quorum(&m["quorum"]),
        votes,
    }
}

fn parse_header(v: &JsonVal) -> BlockHeaderWire {
    let m = v.as_obj();
    let hashes = m["hashes"]
        .as_arr()
        .iter()
        .map(|h| decode_fixed::<32>(h.as_str()))
        .collect();
    let pm = m["parent"].as_obj();
    let parent = match pm["variant"].as_str() {
        "Quorum" => BlockParentWire::Quorum(parse_quorum(&pm["quorum"])),
        "Timeout" => {
            let extra = match &pm["extra"] {
                JsonVal::Null => None,
                other => Some(parse_quorum(other)),
            };
            BlockParentWire::Timeout {
                certificate: parse_timeout(&pm["certificate"]),
                extra,
            }
        }
        other => panic!("unknown parent variant {other}"),
    };
    BlockHeaderWire {
        address: decode_fixed::<20>(m["address"].as_str()),
        hashes,
        packed_date: m["packed_date"].as_u64() as u32,
        second_of_day: m["second_of_day"].as_u64() as u32,
        nanoseconds: m["nanoseconds"].as_u64() as u32,
        parent,
    }
}

fn parse_client(v: &JsonVal) -> ClientWire {
    let m = v.as_obj();
    let bm = m["block"].as_obj();
    let commit_proof = match &bm["commit_proof"] {
        JsonVal::Null => None,
        other => {
            let cm = other.as_obj();
            Some(CommitProofWire {
                signature: parse_sig(&cm["signature"]),
                header: parse_header(&cm["header"]),
                quorum: parse_quorum(&cm["quorum"]),
            })
        }
    };
    let attachments = m["attachments"]
        .as_arr()
        .iter()
        .map(|row| {
            let rm = row.as_obj();
            Attachment {
                id: decode_fixed::<32>(rm["id"].as_str()),
                bytes: Arc::<[u8]>::from(decode_hex(rm["bytes_hex"].as_str())),
            }
        })
        .collect();
    ClientWire {
        block: BlockWire {
            signature: parse_sig(&bm["signature"]),
            header: parse_header(&bm["header"]),
            commit_proof,
        },
        attachments,
    }
}

fn parse_rows(v: &JsonVal) -> Vec<([u8; 20], u64)> {
    v.as_arr()
        .iter()
        .map(|row| {
            let rm = row.as_obj();
            (decode_fixed::<20>(rm["addr"].as_str()), rm["value"].as_u64())
        })
        .collect()
}

fn parse_keys(v: &JsonVal) -> Vec<[u8; 20]> {
    v.as_arr()
        .iter()
        .map(|k| decode_fixed::<20>(k.as_str()))
        .collect()
}

fn parse_status(v: &JsonVal) -> StatusWire {
    let m = v.as_obj();
    let snapshot = match &m["snapshot"] {
        JsonVal::Null => None,
        other => {
            let sm = other.as_obj();
            let map_and_set = match &sm["map_and_set"] {
                JsonVal::Null => None,
                ms => {
                    let msm = ms.as_obj();
                    Some((parse_rows(&msm["rows"]), parse_keys(&msm["keys"])))
                }
            };
            let addresses = match &sm["addresses"] {
                JsonVal::Null => None,
                a => Some(parse_keys(&a.as_obj()["keys"])),
            };
            let values = parse_rows(&sm["values"].as_obj()["rows"]);
            Some(SnapshotWire {
                map_and_set,
                addresses,
                values,
            })
        }
    };
    StatusWire {
        sender: decode_fixed::<20>(m["sender"].as_str()),
        word_78: m["word_78"].as_u64(),
        word_a4: m["word_a4"].as_u64() as u32,
        signed_80: m["signed_80"].as_i64(),
        word_88: m["word_88"].as_u64(),
        snapshot,
    }
}

enum OwnedEntry {
    Header(BlockSignature, Box<BlockHeaderWire>),
    Client(Box<ClientWire>),
    Vote(BlockSignature, [u8; 20], [u64; 5], [u8; 32], [u8; 20]),
    TimeoutVote(BlockSignature, [u8; 20], [u64; 3], QuorumWire),
    Timeout(TimeoutWire),
    Status(BlockSignature, StatusWire),
    Pair(BlockSignature, [u8; 20], [u8; 20], u32, u64, [u8; 20]),
    Bytes(Vec<u8>),
    NumberHash(u64, [u8; 32]),
}

impl OwnedEntry {
    fn as_entry(&self) -> Entry<'_> {
        match self {
            OwnedEntry::Header(s, h) => Entry::Header(s, h),
            OwnedEntry::Client(c) => Entry::Client(c),
            OwnedEntry::Vote(s, a, w, h, e) => Entry::Vote(s, *a, *w, *h, *e),
            OwnedEntry::TimeoutVote(s, a, w, q) => Entry::TimeoutVote(s, *a, *w, q),
            OwnedEntry::Timeout(t) => Entry::Timeout(t),
            OwnedEntry::Status(s, st) => Entry::Status(s, st),
            OwnedEntry::Pair(s, a, b, x, y, e) => Entry::Pair(s, *a, *b, *x, *y, *e),
            OwnedEntry::Bytes(b) => Entry::Bytes(b),
            OwnedEntry::NumberHash(n, h) => Entry::NumberHash(*n, *h),
        }
    }
}

fn parse_owned_entry(v: &JsonVal) -> OwnedEntry {
    let m = v.as_obj();
    match m["variant"].as_str() {
        "Header" => OwnedEntry::Header(parse_sig(&m["sig"]), Box::new(parse_header(&m["header"]))),
        "Client" => OwnedEntry::Client(Box::new(parse_client(&m["client"]))),
        "Vote" => {
            let wa = m["words"].as_arr();
            assert_eq!(wa.len(), 5);
            let mut words = [0u64; 5];
            for (d, s) in words.iter_mut().zip(wa) {
                *d = s.as_u64();
            }
            OwnedEntry::Vote(
                parse_sig(&m["sig"]),
                decode_fixed::<20>(m["sender"].as_str()),
                words,
                decode_fixed::<32>(m["hash"].as_str()),
                decode_fixed::<20>(m["extra"].as_str()),
            )
        }
        "TimeoutVote" => {
            let wa = m["words"].as_arr();
            assert_eq!(wa.len(), 3);
            let words = [wa[0].as_u64(), wa[1].as_u64(), wa[2].as_u64()];
            OwnedEntry::TimeoutVote(
                parse_sig(&m["sig"]),
                decode_fixed::<20>(m["sender"].as_str()),
                words,
                parse_quorum(&m["quorum"]),
            )
        }
        "Timeout" => OwnedEntry::Timeout(parse_timeout(&m["timeout"])),
        "Status" => OwnedEntry::Status(parse_sig(&m["sig"]), parse_status(&m["status"])),
        "Pair" => OwnedEntry::Pair(
            parse_sig(&m["sig"]),
            decode_fixed::<20>(m["a"].as_str()),
            decode_fixed::<20>(m["b"].as_str()),
            m["x"].as_u64() as u32,
            m["y"].as_u64(),
            decode_fixed::<20>(m["extra"].as_str()),
        ),
        "Bytes" => OwnedEntry::Bytes(decode_hex(m["bytes_hex"].as_str())),
        "NumberHash" => {
            OwnedEntry::NumberHash(m["number"].as_u64(), decode_fixed::<32>(m["hash"].as_str()))
        }
        other => panic!("unknown batch entry variant {other}"),
    }
}

fn parse_forward_frame(case: &BTreeMap<String, JsonVal>) -> ForwardFrame {
    let origin = decode_fixed::<20>(case["origin"].as_str());
    let bm = case["body"].as_obj();
    let body = match bm["variant"].as_str() {
        "Opaque" => Body::Opaque(decode_hex(bm["bytes_hex"].as_str())),
        "Timeout" => Body::Timeout(parse_timeout(&bm["timeout"])),
        "Header" => Body::Header(parse_sig(&bm["sig"]), Box::new(parse_header(&bm["header"]))),
        "Vote" => {
            let wa = bm["words"].as_arr();
            assert_eq!(wa.len(), 5);
            let mut words = [0u64; 5];
            for (d, s) in words.iter_mut().zip(wa) {
                *d = s.as_u64();
            }
            Body::Vote(
                parse_sig(&bm["sig"]),
                decode_fixed::<20>(bm["sender"].as_str()),
                words,
                decode_fixed::<32>(bm["hash"].as_str()),
            )
        }
        "TimeoutVote" => {
            let wa = bm["words"].as_arr();
            assert_eq!(wa.len(), 3);
            let words = [wa[0].as_u64(), wa[1].as_u64(), wa[2].as_u64()];
            Body::TimeoutVote(
                parse_sig(&bm["sig"]),
                decode_fixed::<20>(bm["sender"].as_str()),
                words,
                parse_quorum(&bm["quorum"]),
            )
        }
        "Status" => Body::Status(parse_sig(&bm["sig"]), parse_status(&bm["status"])),
        "Pair" => Body::Pair(
            parse_sig(&bm["sig"]),
            decode_fixed::<20>(bm["a"].as_str()),
            decode_fixed::<20>(bm["b"].as_str()),
            bm["x"].as_u64() as u32,
            bm["y"].as_u64(),
        ),
        other => panic!("unknown forward body variant {other}"),
    };
    ForwardFrame { origin, body }
}

#[test]
fn replay_all_node115_emulated_wire_encoder_vectors() {
    let mut selector_count = 0usize;
    let mut batch_count = 0usize;
    let mut entry_grow_count = 0usize;
    let mut forward_count = 0usize;

    for line in VECTORS_JSONL.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let mut p = Parser::new(line);
        let root = p.parse_val();
        p.skip_ws();
        assert_eq!(p.pos, line.len(), "trailing bytes on JSONL line");

        let obj = root.as_obj();
        let case = obj["case"].as_obj();
        let expected = obj["expected"].as_obj();
        let id = case["id"].as_str();
        let kind = case["kind"].as_str();
        let status = expected["status"].as_str();

        match kind {
            "selector" => {
                selector_count += 1;
                let frame = SelectorFrame {
                    prefix: case["prefix"].as_u64() as u8,
                    selector: case["selector"].as_u64() as u8,
                };
                if status == "ok" {
                    let expected_bytes = decode_hex(expected["output_hex"].as_str());
                    assert_eq!(expected["len"].as_u64() as usize, expected_bytes.len());
                    assert_eq!(expected["cap"].as_u64(), 3);

                    let actual = encode_to_vec_sized(&frame, standard())
                        .unwrap_or_else(|e| panic!("{id}: selector encode failed: {e:?}"));
                    assert_eq!(actual, expected_bytes, "{id}: selector bytes mismatch");

                    // Also cross-check SizeWriter and SliceWriter parity.
                    let mut sw = EncoderImpl::new(SizeWriter::new(), standard());
                    frame.encode(&mut sw).unwrap();
                    assert_eq!(sw.into_writer().bytes_written, 3, "{id}: size mismatch");

                    let mut dst = [0xAAu8; 3];
                    let written = encode_into_slice(frame, &mut dst, standard()).unwrap();
                    assert_eq!(written, 3);
                    assert_eq!(&dst[..], expected_bytes.as_slice());
                } else {
                    assert_eq!(status, "noreturn", "{id}: unexpected status {status}");
                    assert_eq!(expected["reason"].as_str(), "handle_error");
                    let args = expected["args"].as_arr();
                    assert_eq!((args[0].as_u64(), args[1].as_u64()), (1, 3));
                    let mut sw = EncoderImpl::new(SizeWriter::new(), standard());
                    frame.encode(&mut sw).unwrap();
                    assert_eq!(
                        sw.into_writer().bytes_written,
                        args[1].as_u64(),
                        "{id}: selector allocation size mismatch"
                    );
                }
            }
            "batch" => {
                batch_count += 1;
                if status == "ok" {
                    let owned: Vec<OwnedEntry> = case["entries"]
                        .as_arr()
                        .iter()
                        .map(parse_owned_entry)
                        .collect();
                    let borrowed: Vec<Entry<'_>> = owned.iter().map(OwnedEntry::as_entry).collect();
                    let actual = batch::encode(&borrowed)
                        .unwrap_or_else(|e| panic!("{id}: batch::encode failed: {e:?}"));
                    let expected_bytes = decode_hex(expected["output_hex"].as_str());
                    assert_eq!(actual, expected_bytes, "{id}: batch wire bytes mismatch");
                    assert_eq!(
                        expected["cap"].as_u64() as usize,
                        expected_bytes.len(),
                        "{id}: two-pass exact cap mismatch"
                    );
                } else {
                    assert_eq!(status, "noreturn", "{id}: unexpected status {status}");
                    match expected["reason"].as_str() {
                        "handle_error" => {
                            let args = expected["args"].as_arr();
                            assert_eq!(args.len(), 2, "{id}: handle_error expects 2 args");
                            match args[0].as_u64() {
                                1 => {
                                    // Allocation refusal: verify Rust's exact encoded length equals #115's malloc(size).
                                    let owned: Vec<OwnedEntry> = case["entries"]
                                        .as_arr()
                                        .iter()
                                        .map(parse_owned_entry)
                                        .collect();
                                    let borrowed: Vec<Entry<'_>> =
                                        owned.iter().map(OwnedEntry::as_entry).collect();
                                    let actual = batch::encode(&borrowed).unwrap_or_else(|e| {
                                        panic!("{id}: batch::encode failed: {e:?}")
                                    });
                                    assert_eq!(
                                        actual.len(),
                                        args[1].as_u64() as usize,
                                        "{id}: Rust length vs #115 malloc size mismatch"
                                    );
                                }
                                0 => {
                                    // Capacity overflow (total size > isize::MAX).
                                    assert!(
                                        args[1].as_u64() >= (1u64 << 63),
                                        "{id}: expected size >= 2^63, got {}",
                                        args[1].as_u64()
                                    );
                                }
                                other => panic!("{id}: unexpected handle_error arg0 {other}"),
                            }
                        }
                        "add_overflow" => {
                            let loc = expected["location"].as_arr();
                            assert_eq!(loc[0].as_str(), "z_forks/bincode-fork/src/enc/write.rs");
                            assert_eq!((loc[1].as_u64(), loc[2].as_u64()), (78, 9));
                            // Verify pure-Rust SizeWriter rejects u64::MAX + 1 with size overflow.
                            let mut sw = EncoderImpl::new(SizeWriter::with_initial(u64::MAX), standard());
                            assert_eq!(
                                sw.write_u8(0),
                                Err(EncodeError::Other("size overflow"))
                            );
                        }
                        other => panic!("{id}: unexpected noreturn reason {other}"),
                    }
                }
            }
            "batch_entry_grow" => {
                entry_grow_count += 1;
                assert_eq!(status, "ok", "{id}: expected ok");
                let prefix = decode_hex(case["prefix_hex"].as_str());
                let owned = parse_owned_entry(&case["entry"]);
                let entry = owned.as_entry();

                let mut enc = EncoderImpl::new(VecWriter::new(), standard());
                enc.write_bytes(&prefix).unwrap();
                entry
                    .encode(&mut enc)
                    .unwrap_or_else(|e| panic!("{id}: Entry::encode failed: {e:?}"));
                let actual = enc.into_writer().into_inner();
                let expected_bytes = decode_hex(expected["output_hex"].as_str());
                assert_eq!(actual, expected_bytes, "{id}: Entry::encode mismatch");

                // Also cross-check SizeWriter matches exact written length.
                let mut sw = EncoderImpl::new(SizeWriter::with_initial(prefix.len() as u64), standard());
                entry.encode(&mut sw).unwrap();
                assert_eq!(
                    sw.into_writer().bytes_written as usize,
                    expected_bytes.len(),
                    "{id}: SizeWriter mismatch"
                );
            }
            "forward" => {
                forward_count += 1;
                assert_eq!(status, "ok", "{id}: expected ok");
                let prefix = decode_hex(case["prefix_hex"].as_str());
                let frame = parse_forward_frame(case);

                let mut enc = EncoderImpl::new(VecWriter::new(), standard());
                enc.write_bytes(&prefix).unwrap();
                frame
                    .encode(&mut enc)
                    .unwrap_or_else(|e| panic!("{id}: ForwardFrame::encode failed: {e:?}"));
                let actual = enc.into_writer().into_inner();
                let expected_bytes = decode_hex(expected["output_hex"].as_str());
                assert_eq!(actual, expected_bytes, "{id}: ForwardFrame wire bytes mismatch");

                // Cross-check two-pass encode_to_vec_sized and Decode round-trip on payload.
                let payload_expected = &expected_bytes[prefix.len()..];
                let via_sized = encode_to_vec_sized(&frame, standard()).unwrap();
                assert_eq!(via_sized, payload_expected, "{id}: encode_to_vec_sized mismatch");
                let (decoded, consumed) =
                    decode_from_slice::<ForwardFrame>(payload_expected, standard())
                        .unwrap_or_else(|e| panic!("{id}: ForwardFrame::decode failed: {e:?}"));
                assert_eq!(consumed, payload_expected.len(), "{id}: decode consumed mismatch");
                assert_eq!(decoded, frame, "{id}: ForwardFrame round-trip mismatch");
            }
            other => panic!("unknown vector kind {other}"),
        }
    }

    assert!(selector_count >= 9, "expected >=9 selector vectors");
    assert!(batch_count >= 12, "expected >=12 batch vectors");
    assert!(entry_grow_count >= 13, "expected >=13 batch_entry_grow vectors");
    assert!(forward_count >= 14, "expected >=14 forward vectors");
}
