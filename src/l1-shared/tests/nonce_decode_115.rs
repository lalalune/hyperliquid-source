use l1_shared::nonce_set::{NonceDecodeError, NonceInvariantError, NonceRing};
use node115_nonce_text::{decode_nonce_text, Failure};

const CASES: &str = include_str!(
    "../../../research/work-items/RE-010-node115-l1-shared-nonce-set-byte-matches/decode.tsv"
);

fn observations(kind: &str, input: &[u8]) -> (&'static str, Option<usize>, Vec<u64>) {
    match kind {
        "pack" => match NonceRing::read_msgpack(input) {
            Ok((ring, n)) => ("ok", Some(n), ring.iter().collect()),
            Err(NonceDecodeError::InvalidEncoding) => ("error", None, vec![]),
            Err(NonceDecodeError::Order(_)) => ("order", None, vec![]),
        },
        "json" => match decode_nonce_text(input, 0, 128) {
            Ok(parsed) => ("ok", Some(parsed.consumed), parsed.values),
            Err(Failure::NotAdmitted) => ("error", None, vec![]),
            Err(Failure::OrderingInvariant) => ("order", None, vec![]),
            Err(e) => panic!("unexpected host or depth error {e:?}"),
        },
        _ => panic!("unknown format"),
    }
}

#[test]
fn five_node_readers() {
    let mut cases = 0;
    for line in CASES.lines().skip(1) {
        let mut fields = line.split('\t');
        let kind = fields.next().unwrap();
        let hex = fields.next().unwrap();
        let input = if hex == "-" {
            vec![]
        } else {
            assert_eq!(hex.len() % 2, 0);
            (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect()
        };
        let (status, consumed, values) = observations(kind, &input);
        let cursor = consumed.map_or_else(|| "-".to_string(), |n| n.to_string());
        let words = if values.is_empty() {
            "-".to_string()
        } else {
            values
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(",")
        };
        assert_eq!(
            fields.collect::<Vec<_>>(),
            [status, &cursor, &words],
            "{line}"
        );
        cases += 1;
    }
    assert_eq!(cases, 649);
}

#[test]
fn messagepack_failure_precedence() {
    use NonceDecodeError::{InvalidEncoding, Order};
    for bytes in [
        &[0xdd, 0xff, 0xff, 0xff, 0xff][..],
        &[0x93, 1, 1, 0xcc],
        &[0x91, 0xca, 0, 0, 0, 0],
    ] {
        assert_eq!(NonceRing::read_msgpack(bytes), Err(InvalidEncoding));
    }
    assert_eq!(
        NonceRing::read_msgpack(&[0x93, 1, 1, 2]),
        Err(Order(NonceInvariantError {
            index: 1,
            prev: 1,
            next: 1
        }))
    );
}
