#[path = "../src/cached.rs"]
mod cached;
use cached::decode_cached_prefix;
use node115_fee_rate_map_codec::{CacheState, ContainerKind, DecodeError, DecodeOutcome};

fn bytes(hex: &str) -> Vec<u8> {
    if hex == "-" {
        return Vec::new();
    }
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn check(corpus: &str, expected_rows: usize) {
    let mut count = 0;
    for row in corpus.lines().skip(1) {
        let fields: Vec<_> = row.split('\t').collect();
        assert_eq!(fields.len(), 10);
        let input = bytes(fields[1]);
        let Some((&marker, remaining)) = input.split_first() else {
            continue;
        };
        let parameter = || fields[6].parse::<u8>().unwrap();
        let expected = match fields[5] {
            "Value" => {
                let words: Vec<_> = fields[7]
                    .split(',')
                    .map(|word| u64::from_str_radix(word, 16).unwrap())
                    .collect();
                DecodeOutcome::Value(words.try_into().unwrap())
            }
            "PanicBoundary" => DecodeOutcome::PanicBoundary(match fields[6] {
                "Array" => ContainerKind::Array,
                "Map" => ContainerKind::Map,
                "Extension" => ContainerKind::Extension,
                other => panic!("unknown container {other}"),
            }),
            error => DecodeOutcome::Error(match error {
                "MarkerEof" => DecodeError::MarkerEof,
                "TruncatedRead" => DecodeError::TruncatedRead,
                "PayloadTooShort" => DecodeError::PayloadTooShort,
                "UnexpectedMarker" => DecodeError::UnexpectedMarker(parameter()),
                "InvalidLength" => DecodeError::InvalidLength(parameter()),
                "ExcessElements" => DecodeError::ExcessElements,
                "InvalidType" => DecodeError::InvalidType,
                "InvalidUtf8" => DecodeError::InvalidUtf8,
                "DepthLimit" => DecodeError::DepthLimit,
                other => panic!("unknown error {other}"),
            }),
        };
        let (category, payload) = match marker {
            0..=0x7f => (0, marker),
            0x80..=0x9f => (marker & 0xf0, marker & 15),
            0xa0..=0xbf => (0xa0, marker & 31),
            0xc0..=0xdf => (marker, 0xff),
            _ => (0xe0, marker),
        };
        let resumed =
            decode_cached_prefix(category, payload, remaining, fields[2].parse().unwrap())
                .expect("wire marker has a cache representation");
        assert_eq!(resumed.outcome, expected, "{} cached", fields[0]);
        assert_eq!(resumed.consumed, fields[3].parse::<usize>().unwrap() - 1);
        assert_eq!(resumed.depth_after, fields[4].parse::<u16>().unwrap());
        assert_eq!(resumed.cache, CacheState::Fresh);
        count += 1;
    }
    assert_eq!(count, expected_rows);
}

#[test]
fn cached_projection_of_marker_and_state_cases() {
    check(
        include_str!(
            "../../../research/work-items/RE-005-node115-fee-rate-map-decode/manual-cases.tsv"
        ),
        921,
    );
}

#[test]
fn cached_projection_of_scalar_witnesses() {
    check(
        include_str!(
            "../../../research/work-items/RE-005-node115-fee-rate-map-decode/scalar-cases.tsv"
        ),
        62,
    );
}

#[test]
fn cached_count_controls_entry_and_does_not_steal_an_element() {
    let tail = [0xcc, 255, 0, 1, 2, 0xc1];
    let read = |count, depth| decode_cached_prefix(0x90, count, &tail, depth).unwrap();
    let ok = read(4, 2);
    assert_eq!(
        ok.outcome,
        DecodeOutcome::Value([
            0x406fe00000000000,
            0,
            0x3ff0000000000000,
            0x4000000000000000
        ])
    );
    assert_eq!((ok.consumed, ok.depth_after), (5, 2));
    let excess = read(5, 2);
    assert_eq!(
        excess.outcome,
        DecodeOutcome::Error(DecodeError::ExcessElements)
    );
    assert_eq!((excess.consumed, excess.depth_after), (5, 2));
    let limited = read(4, 1);
    assert_eq!(
        limited.outcome,
        DecodeOutcome::Error(DecodeError::DepthLimit)
    );
    assert_eq!((limited.consumed, limited.depth_after), (0, 0));
    let corrupt = decode_cached_prefix(0x90, 4, &[0xcc, 255, 0xc1, 1, 2], 2).unwrap();
    assert_eq!(
        corrupt.outcome,
        DecodeOutcome::Error(DecodeError::UnexpectedMarker(0xc1))
    );
    assert_eq!(
        (corrupt.consumed, corrupt.depth_after, corrupt.cache),
        (3, 1, CacheState::Fresh)
    );
}

#[test]
fn refuses_non_wire_cache_pairs_before_dispatch() {
    for (category, payload) in [
        (1, 0),
        (0, 128),
        (0x80, 16),
        (0x90, 16),
        (0x94, 4),
        (0xa0, 32),
        (0xe0, 0xdf),
        (255, 0),
    ] {
        assert_eq!(decode_cached_prefix(category, payload, &[], 2), None);
    }
}

#[test]
fn long_payloads_and_maximal_array_survive_the_scratch_boundary() {
    let mut tail = vec![0, 0, 1, 0];
    tail.extend(0u8..=255);
    let binary = decode_cached_prefix(0xc6, 0, &tail, 0).unwrap();
    assert_eq!(binary.consumed, 260);
    assert_eq!(
        binary.outcome,
        DecodeOutcome::Value([0, 1f64.to_bits(), 2f64.to_bits(), 3f64.to_bits()])
    );
    let short = decode_cached_prefix(0xc6, 0, &tail[..259], 0).unwrap();
    assert_eq!(short.consumed, 4);
    assert_eq!(
        short.outcome,
        DecodeOutcome::Error(DecodeError::PayloadTooShort)
    );
    tail[4..259].fill(b'a');
    let text = decode_cached_prefix(0xdb, 0, &tail, 1).unwrap();
    assert_eq!(text.consumed, 260);
    assert_eq!(text.outcome, DecodeOutcome::Error(DecodeError::InvalidUtf8));
    let mut array = vec![0, 0, 0, 4];
    for _ in 0..4 {
        array.push(0xcb);
        array.extend([0xff; 8]);
    }
    array.push(0xc1);
    let result = decode_cached_prefix(0xdd, 0, &array, 2).unwrap();
    assert_eq!(result.consumed, 40);
    assert_eq!(result.outcome, DecodeOutcome::Value([u64::MAX; 4]));
}
