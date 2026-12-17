//! The chain-enum decoders against vectors emulated from the node #115 machine code
//! (`research/work-items/RE-015-node115-chain-decode-emulation/emulate.py`, shared interpreter
//! `tools/x86_115.py`). Every row is compared field by field: result tag, chain tag, consumed
//! bytes and the error payload. Mutant decoders and corrupted vector files must be rejected.
//! The joined thread's own copy `0x478c610`
//! (`research/work-items/RE-015-node115-join-chain-decode/verify.py`) is checked on the same corpus.

use node115_chain_name_codec::msgpack::{
    byte_payload_chain, decode_chain_msgpack, marker_parts, ChainDecodeError, Eof, Unexpected,
};
use node115_chain_name_codec::ChainName;

const VECTORS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../research/work-items/RE-015-node115-chain-decode-emulation/vectors.tsv"
));
const JOIN_VECTORS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../research/work-items/RE-015-node115-join-chain-decode/vectors.tsv"
));
const EOF_MESSAGE: &str = "io kind 37 \"failed to fill whole buffer\"";
const MSGPACK_ROWS: usize = 128;

type Decoded = (Result<ChainName, ChainDecodeError>, usize);
type Decode<'a> = &'a dyn Fn(&[u8]) -> Decoded;
type Element<'a> = &'a dyn Fn(u8) -> Result<ChainName, ChainDecodeError>;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if text == "-" {
        return Some(Vec::new());
    }
    (0..text.len())
        .step_by(2)
        .map(|at| text.get(at..at + 2).and_then(|pair| u8::from_str_radix(pair, 16).ok()))
        .collect()
}

fn unexpected(value: &Unexpected) -> String {
    match value {
        Unexpected::Bool(value) => format!("bool {}", u8::from(*value)),
        Unexpected::Unsigned(value) => format!("unsigned {value}"),
        Unexpected::Signed(value) => format!("signed {value}"),
        Unexpected::Float(value) => format!("float {value:?}"),
        Unexpected::Unit => "unit".into(),
        Unexpected::NewtypeStruct => "newtype_struct".into(),
        Unexpected::Seq => "seq".into(),
        Unexpected::Map => "map".into(),
    }
}

/// (result tag, chain tag, note) in the notation of `vectors.tsv`.
fn render(result: &Result<ChainName, ChainDecodeError>) -> (String, String, String) {
    let error = match result {
        Ok(chain) => return ("9".into(), chain.tag().to_string(), "-".into()),
        Err(error) => error,
    };
    let note = match error {
        ChainDecodeError::DepthLimit => "depth limit".into(),
        ChainDecodeError::MarkerRead | ChainDecodeError::DataRead(Eof::ReadExact) => EOF_MESSAGE.into(),
        ChainDecodeError::DataRead(Eof::Body) => "io kind 37".into(),
        ChainDecodeError::TypeMismatch(marker) => match marker_parts(*marker) {
            (base, Some(payload)) => format!("marker {base:#04x} payload {payload}"),
            (base, None) => format!("marker {base:#04x}"),
        },
        ChainDecodeError::LengthMismatch(len) => format!("length {len}"),
        ChainDecodeError::UnknownVariant(name) => format!(
            "unknown variant `{{}}`, expected {{}} | name {}",
            if name.is_empty() { "-".into() } else { hex(name) }
        ),
        ChainDecodeError::InvalidIndex(value) => format!("invalid value: {{}}, expected {{}} | unsigned {value}"),
        ChainDecodeError::InvalidType(value) => format!("invalid type: {{}}, expected {{}} | {}", unexpected(value)),
        ChainDecodeError::Utf8 { valid_up_to, error_len } => format!(
            "utf8 valid_up_to {valid_up_to} error_len {}",
            error_len.map_or("-".to_string(), |len| len.to_string())
        ),
    };
    (error.tag().to_string(), "-".into(), note)
}

/// Every disagreement between `text` and the decoders, plus structural problems of the file.
fn problems(text: &str, decode: Decode<'_>, element: Element<'_>) -> Vec<String> {
    let mut problems = Vec::new();
    let (mut bytes_seen, mut msgpack, mut successes, mut error_tags) = ([0u32; 256], 0, [0u32; 4], Vec::new());
    for line in text.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<&str> = line.split('\t').collect();
        let [decoder, case, input, tag, value, consumed, note] = fields[..] else {
            problems.push(format!("malformed row: {line}"));
            continue;
        };
        let Some(input) = unhex(input) else {
            problems.push(format!("{case}: bad input hex"));
            continue;
        };
        let (got, got_consumed) = match decoder {
            "0x2f35c20" => {
                msgpack += 1;
                let (result, consumed) = decode(&input);
                (render(&result), consumed.to_string())
            }
            "0x467f840" if input.len() == 1 => {
                bytes_seen[usize::from(input[0])] += 1;
                (render(&element(input[0])), "-".to_string())
            }
            _ => {
                problems.push(format!("{case}: unknown decoder row"));
                continue;
            }
        };
        if decoder == "0x2f35c20" {
            match tag.parse::<usize>() {
                Ok(9) => successes[value.parse::<usize>().unwrap_or(0).min(3)] += 1,
                Ok(other) if !error_tags.contains(&other) => error_tags.push(other),
                _ => {}
            }
        }
        let want = (tag.to_string(), value.to_string(), note.to_string());
        if got != want || got_consumed != consumed {
            problems.push(format!("{decoder} {case}: model {got:?} consumed {got_consumed}, target {want:?} consumed {consumed}"));
        }
    }
    if bytes_seen.iter().any(|&seen| seen != 1) {
        problems.push("0x467f840 rows must cover every byte exactly once".into());
    }
    if msgpack != MSGPACK_ROWS {
        problems.push(format!("expected {MSGPACK_ROWS} 0x2f35c20 rows, found {msgpack}"));
    }
    if successes.iter().any(|&count| count < 13) {
        problems.push(format!("each chain needs at least 13 accepted encodings: {successes:?}"));
    }
    error_tags.sort_unstable();
    if error_tags != [0, 1, 2, 4, 6, 7] {
        problems.push(format!("error tags covered: {error_tags:?}"));
    }
    problems
}

#[test]
fn every_emulated_vector_matches_the_model() {
    let problems = problems(VECTORS, &decode_chain_msgpack, &byte_payload_chain);
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn mutant_decoders_are_rejected() {
    let swap_testnet: Decode<'_> = &|input| match decode_chain_msgpack(input) {
        (Ok(ChainName::Testnet), consumed) => (Ok(ChainName::Mainnet), consumed),
        other => other,
    };
    let ignore_case: Decode<'_> = &|input| match decode_chain_msgpack(input) {
        (Err(ChainDecodeError::UnknownVariant(name)), consumed) => {
            let found = ChainName::ALL.into_iter().find(|chain| chain.name().as_bytes().eq_ignore_ascii_case(&name));
            (found.ok_or(ChainDecodeError::UnknownVariant(name)), consumed)
        }
        other => other,
    };
    let wrap_index: Decode<'_> = &|input| match decode_chain_msgpack(input) {
        (Err(ChainDecodeError::InvalidIndex(value)), consumed) => {
            (Ok(ChainName::from_tag((value % 4) as u8).unwrap()), consumed)
        }
        other => other,
    };
    let consume_on_error: Decode<'_> = &|input| match decode_chain_msgpack(input) {
        (Err(error), consumed) => (Err(error), input.len().max(consumed)),
        ok => ok,
    };
    let lossy_strings: Decode<'_> = &|input| match decode_chain_msgpack(input) {
        (Err(ChainDecodeError::Utf8 { .. }), consumed) => {
            let name = String::from_utf8_lossy(&input[1..consumed]).into_owned().into_bytes();
            (Err(ChainDecodeError::UnknownVariant(name)), consumed)
        }
        other => other,
    };
    let nil_free_map: Decode<'_> = &|input| match decode_chain_msgpack(input) {
        (Err(ChainDecodeError::TypeMismatch(_)), consumed) if input.first() != Some(&0xc1) => {
            (decode_chain_msgpack(&input[1..]).0, consumed)
        }
        other => other,
    };
    let accept_low_bytes: Element<'_> = &|byte| ChainName::from_tag(byte).ok_or(ChainDecodeError::InvalidIndex(0));
    let mutants: [(&str, Decode<'_>); 6] = [
        ("Testnet reported as Mainnet", swap_testnet),
        ("ASCII case-insensitive names", ignore_case),
        ("indices taken modulo 4", wrap_index),
        ("errors consume the whole input", consume_on_error),
        ("invalid UTF-8 strings reported as unknown variants", lossy_strings),
        ("one-entry maps accept any value", nil_free_map),
    ];
    for (name, mutant) in mutants {
        assert!(!problems(VECTORS, mutant, &byte_payload_chain).is_empty(), "mutant not rejected: {name}");
    }
    assert!(!problems(VECTORS, &decode_chain_msgpack, accept_low_bytes).is_empty(), "0x467f840 mutant not rejected");
}

#[test]
fn corrupted_vector_files_are_rejected() {
    let corruptions = [
        ("fixstr Mainnet\ta74d61696e6e6574\t9\t3", "fixstr Mainnet\ta74d61696e6e6574\t9\t2"),
        ("uint8 4\tcc04\t6\t-\t2", "uint8 4\tcc04\t6\t-\t1"),
        ("name 4d61696e\n", "name 6d61696e\n"),
        ("marker 0xe0 payload 255", "marker 0xff"),
        ("byte 7\t07\t6\t-\t-\tinvalid type: {}, expected {} | unsigned 7", "byte 7\t07\t9\t3\t-\t-"),
    ];
    for (from, to) in corruptions {
        assert_eq!(VECTORS.matches(from).count(), 1, "corruption anchor {from:?}");
        let text = VECTORS.replacen(from, to, 1);
        assert!(!problems(&text, &decode_chain_msgpack, &byte_payload_chain).is_empty(), "accepted {to:?}");
    }
    let dropped: String = VECTORS.lines().filter(|line| !line.contains("\tbin16 Mainnet\t")).map(|line| format!("{line}\n")).collect();
    assert!(!problems(&dropped, &decode_chain_msgpack, &byte_payload_chain).is_empty(), "accepted a dropped row");
}

/// Disagreements between the `0x478c610` rows of `text` and `decode`; the rows must use the
/// `0x2f35c20` corpus of `VECTORS` in the same order.
fn join_problems(text: &str, decode: Decode<'_>) -> Vec<String> {
    let mut problems = Vec::new();
    let mut rows = Vec::new();
    for line in text.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<&str> = line.split('\t').collect();
        let [decoder, case, input, tag, value, consumed, note] = fields[..] else {
            problems.push(format!("malformed row: {line}"));
            continue;
        };
        if decoder != "0x478c610" {
            problems.push(format!("{case}: unknown decoder row"));
            continue;
        }
        let Some(bytes) = unhex(input) else {
            problems.push(format!("{case}: bad input hex"));
            continue;
        };
        let (result, got_consumed) = decode(&bytes);
        let got = render(&result);
        let want = (tag.to_string(), value.to_string(), note.to_string());
        if got != want || got_consumed.to_string() != consumed {
            problems.push(format!("0x478c610 {case}: model {got:?} consumed {got_consumed}, target {want:?} consumed {consumed}"));
        }
        rows.push((case.to_string(), input.to_string()));
    }
    let corpus: Vec<(String, String)> = VECTORS
        .lines()
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .filter(|fields| fields.first() == Some(&"0x2f35c20") && fields.len() > 2)
        .map(|fields| (fields[1].to_string(), fields[2].to_string()))
        .collect();
    if rows != corpus {
        problems.push(format!("0x478c610 rows ({}) must follow the {} corpus rows in order", rows.len(), corpus.len()));
    }
    problems
}

#[test]
fn joined_thread_decoder_vectors_match_the_model() {
    let problems = join_problems(JOIN_VECTORS, &decode_chain_msgpack);
    assert!(problems.is_empty(), "{problems:#?}");
    let swap_testnet: Decode<'_> = &|input| match decode_chain_msgpack(input) {
        (Ok(ChainName::Testnet), consumed) => (Ok(ChainName::Mainnet), consumed),
        other => other,
    };
    assert!(!join_problems(JOIN_VECTORS, swap_testnet).is_empty(), "mutant not rejected");
    let anchor = "fixstr Mainnet\ta74d61696e6e6574\t9\t3";
    assert_eq!(JOIN_VECTORS.matches(anchor).count(), 1, "corruption anchor");
    let corrupted = JOIN_VECTORS.replacen(anchor, "fixstr Mainnet\ta74d61696e6e6574\t9\t2", 1);
    assert!(!join_problems(&corrupted, &decode_chain_msgpack).is_empty(), "accepted a corrupted row");
    let dropped: String =
        JOIN_VECTORS.lines().filter(|line| !line.contains("\tbin16 Mainnet\t")).map(|line| format!("{line}\n")).collect();
    assert!(!join_problems(&dropped, &decode_chain_msgpack).is_empty(), "accepted a dropped row");
}
