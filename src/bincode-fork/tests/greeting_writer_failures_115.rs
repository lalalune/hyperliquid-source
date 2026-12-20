//! Observe every allocation boundary of the complete #115 greeting vectors.
//! The two copies agree in the static replay. Rust encodes their common value.
#[path = "support/growth.rs"]
mod growth;

use bincode_fork::abci::AbciStreamGreeting;
use bincode_fork::{Encode, decode_from_slice, encode_to_vec, standard};

const ORIGINAL: &str =
    include_str!("../../../research/work-items/RE-005-i3907-greeting-encode-emulation/vectors.tsv");
const FAILURES: &str =
    include_str!("../../../research/work-items/RE-005-i3907-writer-failure-contracts/greeting.tsv");

#[test]
fn greeting_refusals_match_both_node115_encoder_copies() {
    let complete: Vec<_> = ORIGINAL
        .lines()
        .skip(1)
        .filter(|line| line.starts_with("enc_b\t"))
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .filter(|f| f[6] == "ok")
        .collect();
    assert_eq!(complete.len(), 82);
    let mut failures = FAILURES.lines();
    assert_eq!(
        failures.next().unwrap(),
        "index\tcase\tkind\tmode\trefuse\toutcome\tcap\tprefix_len\trequests"
    );
    let (mut initial, mut growing) = (0, 0);
    for mut row in growth::rows(failures) {
        let f = &row.fields;
        assert_eq!(f.len(), 9);
        let source = &complete[f[0].parse::<usize>().unwrap()];
        assert_eq!(f[1..4], source[1..4]);
        let wire = source[5];
        let input: Vec<_> = (0..wire.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&wire[i..i + 2], 16).unwrap())
            .collect();
        let (mut value, used) =
            decode_from_slice::<AbciStreamGreeting>(&input, standard()).unwrap();
        assert_eq!(used, input.len());
        if let AbciStreamGreeting::Kind0 { hash, .. } = &mut value {
            hash.normalize_maps();
        }
        assert_eq!(f[5], "refused");
        match f[3] {
            "two-pass" => {
                assert_eq!(f[4], "1");
                assert_eq!(&f[6..8], ["0", "0"]);
                assert_eq!(f[8], source[8]);
                row.refuse_initial(f[8].parse().unwrap(), || encode_to_vec(&value, standard()));
                initial += 1;
            }
            "grow" => {
                // Static replay compares the entire live prefix to the complete output.
                let output = if source[9] == "=input" {
                    wire
                } else {
                    source[9]
                };
                let n = f[7].parse::<usize>().unwrap();
                row.fields
                    .insert(8, if n == 0 { "-" } else { &output[..2 * n] });
                row.encode(0, 0, 4, standard(), |enc| value.encode(enc));
                growing += 1;
            }
            other => panic!("mode {other}"),
        }
    }
    assert_eq!((initial, growing), (41, 231));
}
