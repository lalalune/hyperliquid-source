//! Cross-checks every node #115 emulated vector in
//! `research/work-items/RE-008-i3926-msg-serializer-emulation-115/vectors.jsonl`
//! byte-for-byte against `node115_consensus::error_serialize` (`0x5a758f0..0x5a77000`, `5,904 B`).
//!
//! Zero external crates; parses `vectors.jsonl` directly in pure safe Rust.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use node115_consensus::{
    Address, CONSENSUS_ERROR_VARIANT_COUNT, ConsensusError, ConsensusHardfork, ConsensusNodeIp,
    serialize_consensus_error_json, serialize_consensus_error_value,
};

const VECTORS_JSONL: &str =
    include_str!("../../../research/work-items/RE-008-i3926-msg-serializer-emulation-115/vectors.jsonl");

#[derive(Debug)]
enum MiniJson {
    Null,
    U64(u64),
    Str(String),
    Arr(Vec<MiniJson>),
    Obj(BTreeMap<String, MiniJson>),
}

impl MiniJson {
    fn as_obj(&self) -> &BTreeMap<String, MiniJson> {
        match self {
            Self::Obj(m) => m,
            other => panic!("expected JSON object, got {other:?}"),
        }
    }

    fn as_str(&self) -> &str {
        match self {
            Self::Str(s) => s,
            other => panic!("expected JSON string, got {other:?}"),
        }
    }

    fn as_u64(&self) -> u64 {
        match self {
            Self::U64(n) => *n,
            other => panic!("expected JSON u64, got {other:?}"),
        }
    }

    fn as_ipv4(&self) -> [u8; 4] {
        match self {
            Self::Arr(items) => {
                assert_eq!(items.len(), 4, "IPv4 array must have 4 octets");
                [
                    u8::try_from(items[0].as_u64()).expect("octet 0"),
                    u8::try_from(items[1].as_u64()).expect("octet 1"),
                    u8::try_from(items[2].as_u64()).expect("octet 2"),
                    u8::try_from(items[3].as_u64()).expect("octet 3"),
                ]
            }
            other => panic!("expected IPv4 array, got {other:?}"),
        }
    }

    fn as_opt_ipv4(&self) -> Option<[u8; 4]> {
        match self {
            Self::Null => None,
            other => Some(other.as_ipv4()),
        }
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> u8 {
        self.skip_ws();
        self.bytes[self.pos]
    }

    fn expect(&mut self, ch: u8) {
        self.skip_ws();
        assert_eq!(self.bytes[self.pos], ch, "expected '{}' at pos {}", ch as char, self.pos);
        self.pos += 1;
    }

    fn parse_value(&mut self) -> MiniJson {
        match self.peek() {
            b'{' => self.parse_obj(),
            b'[' => self.parse_arr(),
            b'"' => MiniJson::Str(self.parse_str()),
            b'n' => {
                assert_eq!(&self.bytes[self.pos..self.pos + 4], b"null");
                self.pos += 4;
                MiniJson::Null
            }
            b'0'..=b'9' => MiniJson::U64(self.parse_u64()),
            other => panic!("unexpected JSON byte '{}' at pos {}", other as char, self.pos),
        }
    }

    fn parse_obj(&mut self) -> MiniJson {
        self.expect(b'{');
        let mut map = BTreeMap::new();
        if self.peek() == b'}' {
            self.pos += 1;
            return MiniJson::Obj(map);
        }
        loop {
            let key = self.parse_str();
            self.expect(b':');
            let val = self.parse_value();
            let prev = map.insert(key, val);
            assert!(prev.is_none(), "duplicate JSON key in vector record");
            match self.peek() {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    break;
                }
                other => panic!("expected ',' or '}}' at pos {}, got '{}'", self.pos, other as char),
            }
        }
        MiniJson::Obj(map)
    }

    fn parse_arr(&mut self) -> MiniJson {
        self.expect(b'[');
        let mut out = Vec::new();
        if self.peek() == b']' {
            self.pos += 1;
            return MiniJson::Arr(out);
        }
        loop {
            out.push(self.parse_value());
            match self.peek() {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    break;
                }
                other => panic!("expected ',' or ']' at pos {}, got '{}'", self.pos, other as char),
            }
        }
        MiniJson::Arr(out)
    }

    fn parse_u64(&mut self) -> u64 {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .expect("ascii digits")
            .parse::<u64>()
            .expect("u64")
    }

    fn parse_str(&mut self) -> String {
        self.expect(b'"');
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return out;
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self.bytes[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                            .expect("unicode escape hex");
                        self.pos += 4;
                        let code = u32::from_str_radix(hex, 16).expect("hex codepoint");
                        out.push(char::from_u32(code).expect("scalar unicode value"));
                    }
                    other => panic!("unsupported escape '\\{}'", other as char),
                }
                continue;
            }
            // Advance one UTF-8 scalar directly from the underlying &str slice.
            let rest = std::str::from_utf8(&self.bytes[self.pos..]).expect("valid utf-8");
            let ch = rest.chars().next().expect("char");
            out.push(ch);
            self.pos += ch.len_utf8();
        }
        panic!("unterminated JSON string");
    }
}

fn decode_hex_vec(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0, "hex string must have even length");
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex byte"))
        .collect()
}

fn decode_h256(hex: &str) -> [u8; 32] {
    let bytes = decode_hex_vec(hex);
    bytes.try_into().expect("32-byte hash")
}

fn decode_h160(hex: &str) -> Address {
    let bytes = decode_hex_vec(hex);
    bytes.try_into().expect("20-byte address")
}

fn build_consensus_error(tag: u8, fields: &BTreeMap<String, MiniJson>) -> ConsensusError {
    match tag {
        0 => ConsensusError::Hardfork {
            hardfork: ConsensusHardfork {
                version: fields["hardfork_version"].as_u64(),
                round: fields["hardfork_round"].as_u64(),
            },
            expected: ConsensusHardfork {
                version: fields["expected_version"].as_u64(),
                round: fields["expected_round"].as_u64(),
            },
        },
        1 => ConsensusError::SignableContentVerifySignature,
        2 => ConsensusError::VerifyQcSignature,
        3 => ConsensusError::BadBlockRound {
            block_round: fields["block_round"].as_u64(),
            last_commit_round: fields["last_commit_round"].as_u64(),
        },
        4 => ConsensusError::BlockAlreadyRegistered(decode_h256(fields["hash"].as_str())),
        5 => ConsensusError::QcRoundBeforeHardfork,
        6 => ConsensusError::QcGenesisInvalid,
        7 => ConsensusError::QcNoQuorum,
        8 => ConsensusError::TcNoQuorum,
        9 => ConsensusError::VerifyTcSignature,
        10 => ConsensusError::TimeoutBadQc,
        11 => ConsensusError::TcBadQc,
        12 => ConsensusError::BlockTcQcRound {
            qc_round: fields["qc_round"].as_u64(),
        },
        13 => ConsensusError::BadBlockProposer {
            proposer: decode_h160(fields["proposer"].as_str()),
            expected: decode_h160(fields["expected"].as_str()),
        },
        14 => ConsensusError::BadHeartbeatAckDestination {
            heartbeat_validator: decode_h160(fields["heartbeat_validator"].as_str()),
            expected: decode_h160(fields["expected"].as_str()),
        },
        15 => ConsensusError::EmptyValidators,
        16 => ConsensusError::Equivocation {
            known_block: fields["known_block"].as_str().to_owned(),
            new_block: fields["new_block"].as_str().to_owned(),
        },
        17 => ConsensusError::RpcNotFound,
        18 => ConsensusError::RpcNoPeerResponse,
        19 => ConsensusError::RpcPeer(fields["message"].as_str().to_owned()),
        20 => ConsensusError::RpcBadResponse,
        21 => ConsensusError::NoClientBlocks,
        22 => ConsensusError::ClientBlockQcRound {
            round: fields["round"].as_u64(),
            expected: fields["expected"].as_u64(),
        },
        23 => ConsensusError::ClientBlockQcHash {
            hash: decode_h256(fields["hash"].as_str()),
            expected: decode_h256(fields["expected"].as_str()),
        },
        24 => ConsensusError::ClientBlockTx(decode_h256(fields["hash"].as_str())),
        25 => ConsensusError::ClientBlockTxHashes,
        26 => ConsensusError::ClientBlockUnexpectedCommitProof,
        27 => ConsensusError::ClientBlockMissingCommitProof,
        28 => ConsensusError::ClientBlockMissingTx(decode_h256(fields["hash"].as_str())),
        29 => ConsensusError::CommitProofChildQc,
        30 => ConsensusError::CommitProofGrandchildQc,
        31 => ConsensusError::CommitProofConsecutive,
        32 => ConsensusError::RpcRequest(fields["message"].as_str().to_owned()),
        33 => ConsensusError::NodeMsgDeserialize(fields["ip"].as_ipv4()),
        34 => ConsensusError::ValidatorIPMismatch {
            validator: decode_h160(fields["validator"].as_str()),
            node_ip: ConsensusNodeIp::Ip(fields["node_ip"].as_ipv4()),
            expected_ip: fields["expected_ip"].as_opt_ipv4().map(ConsensusNodeIp::Ip),
        },
        35 => ConsensusError::AddTxDuplicate(decode_h256(fields["hash"].as_str())),
        36 => ConsensusError::AddTxCommitted(decode_h256(fields["hash"].as_str())),
        37 => ConsensusError::AddTxNotSignedAction(decode_h256(fields["hash"].as_str())),
        38 => ConsensusError::TxUnexpectedBroadcaster {
            tx_hash: decode_h256(fields["tx_hash"].as_str()),
            broadcaster: decode_h160(fields["broadcaster"].as_str()),
        },
        39 => ConsensusError::AddTxDuplicateBroadcasterNonce {
            tx_hash: decode_h256(fields["tx_hash"].as_str()),
            existing_tx_hash: decode_h256(fields["existing_tx_hash"].as_str()),
        },
        40 => ConsensusError::MissingValidatorSetRound(fields["round"].as_u64()),
        41 => ConsensusError::BlockTooManyTxs(fields["count"].as_u64()),
        42 => ConsensusError::BlockDuplicateTx(decode_h256(fields["hash"].as_str())),
        43 => ConsensusError::TxTooLarge {
            tx_hash: decode_h256(fields["tx_hash"].as_str()),
            n_bytes: fields["n_bytes"].as_u64(),
        },
        44 => ConsensusError::SignerNotValidator(decode_h160(fields["validator"].as_str())),
        45 => ConsensusError::CertifiedRoundsOutOfOrder {
            round: fields["round"].as_u64(),
            certified_parent_round: fields["certified_parent_round"].as_u64(),
            committed_round: fields["committed_round"].as_u64(),
        },
        other => panic!("unexpected consensus Error tag {other}"),
    }
}

#[test]
fn all_emulated_node115_vectors_match_byte_for_byte() {
    let mut seen_tags = BTreeSet::new();
    let mut count = 0usize;

    for (line_no, raw_line) in VECTORS_JSONL.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parser = Parser::new(line);
        let parsed = parser.parse_value();
        parser.skip_ws();
        assert_eq!(parser.pos, line.len(), "trailing bytes on line {}", line_no + 1);

        let obj = parsed.as_obj();
        let vid = obj["id"].as_str();
        let tag = u8::try_from(obj["tag"].as_u64()).expect("tag fits u8");
        let variant = obj["variant"].as_str();
        let fields = obj["fields"].as_obj();
        let expected_json = obj["expected_json"].as_str();
        let expected_bytes = decode_hex_vec(obj["expected_json_hex"].as_str());

        assert_eq!(
            expected_json.as_bytes(),
            expected_bytes.as_slice(),
            "{vid}: expected_json and expected_json_hex disagree"
        );

        let err = build_consensus_error(tag, fields);
        assert_eq!(err.tag(), tag, "{vid}: discriminant tag mismatch");
        assert_eq!(err.variant_name(), variant, "{vid}: variant name mismatch");

        let got_json = serialize_consensus_error_json(&err);
        let got_val_json = serialize_consensus_error_value(&err).to_json_string();
        let got_bytes = err.to_json_bytes();

        assert_eq!(got_json, expected_json, "{vid}: JSON string mismatch");
        assert_eq!(got_val_json, expected_json, "{vid}: ErrorJsonValue mismatch");
        assert_eq!(got_bytes, expected_bytes, "{vid}: raw UTF-8 JSON bytes mismatch");

        seen_tags.insert(tag);
        count += 1;
    }

    assert_eq!(count, 65, "expected all 65 emulated vectors");
    assert_eq!(
        seen_tags.len(),
        CONSENSUS_ERROR_VARIANT_COUNT,
        "vectors must cover all 46 ConsensusError variants (0..=45)"
    );
    for tag in 0..u8::try_from(CONSENSUS_ERROR_VARIANT_COUNT).expect("46 fits u8") {
        assert!(seen_tags.contains(&tag), "missing coverage for tag {tag}");
    }
}
