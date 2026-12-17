//! Replays rows interpreted from both node #115 copies of the one-word reader
//! (0x2cd7ac0, 0x5821250) and four-word reader (0x2cd7d90, 0x5821540)
//! (RE-005-node115-u64-reader-emulation).

use node115_gossip_rpc_request_reader::{Error, Reader};

#[test]
fn reads_match_target_rows() {
    let mut checked = 0;
    for row in include_str!("target_emulation.tsv").lines().skip(1) {
        let field: Vec<&str> = row.split('\t').collect();
        let input: Vec<u8> = match field[3] {
            "-" => Vec::new(),
            hex => (0..hex.len())
                .step_by(2)
                .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
                .collect(),
        };
        let limit = (field[1] != "-").then(|| field[1].parse().unwrap());
        let mut reader = Reader::new(&input, limit, field[2].parse().unwrap());

        let result = match field[0] {
            "1" => reader.read_u64().map(|value| value.to_string()),
            "4" => reader
                .read_four()
                .map(|[a, b, c, d]| format!("{a},{b},{c},{d}")),
            words => panic!("unexpected word count {words}"),
        };
        let outcome = match result {
            Ok(values) => format!("ok:{values}"),
            Err(Error::UnexpectedEnd { additional }) => format!("end:{additional}"),
            Err(Error::Limit) => "limit".into(),
            Err(Error::Invalid {
                expected_raw,
                found_raw,
            }) => format!("invalid:{expected_raw}:{found_raw}"),
        };

        let consumed: usize = field[5].parse().unwrap();
        assert_eq!(outcome, field[4], "{row}");
        assert_eq!(reader.remaining(), &input[consumed..], "{row}");
        assert_eq!(reader.charged().to_string(), field[6], "{row}");
        checked += 1;
    }
    assert_eq!(checked, 2571);
}
