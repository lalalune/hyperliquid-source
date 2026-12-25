//! Lockup field of the two #115 Vault encodings. See RE-010-node115-vault-withdrawal/lockup-wire.
use node115_abci::state::state_vaults::{append_lockup_duration, decode_lockup_duration};

const ROWS: &str = include_str!(
    "../../../research/work-items/RE-010-node115-vault-withdrawal/lockup-wire/records.tsv"
);

fn bytes(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn field_matches_map_and_sequence_readers() {
    let mut seen = [false; 256];
    for line in ROWS.lines().skip(1) {
        let mut fields = line.split('\t');
        let data = bytes(fields.next().unwrap());
        let result = fields.next().unwrap();
        let used = fields.next().unwrap();
        if let Some(&marker) = data.first() {
            seen[usize::from(marker)] = true;
        }
        match decode_lockup_duration(&data) {
            Ok((seconds, n)) => {
                assert_eq!(format!("{:016x}", seconds.to_bits()), result, "{line}");
                assert_eq!(n.to_string(), used, "{line}");
            }
            Err(err) => {
                assert_eq!(err.to_string(), result, "{line}");
                assert_eq!(used, "-", "{line}");
            }
        }
    }
    assert!(seen.into_iter().all(|found| found));
}

#[test]
fn writer_preserves_bits_before_reader_validation() {
    for line in include_str!(
        "../../../research/work-items/RE-010-node115-vault-withdrawal/lockup-wire/writers.tsv"
    )
    .lines()
    .skip(1)
    {
        let mut fields = line.split('\t');
        let bits = u64::from_str_radix(fields.next().unwrap(), 16).unwrap();
        let value = f64::from_bits(bits);
        let reaches_expiry = !line.ends_with("\t-");
        assert_eq!(reaches_expiry, value.is_finite() && value >= 0.0);
        for named in [false, true] {
            let mut dst = vec![1, 2, 3];
            append_lockup_duration(&mut dst, named, value);
            assert_eq!(&dst[..3], &[1, 2, 3]);
            assert_eq!(&dst[3..], bytes(fields.next().unwrap()), "{line}");
            let at = if named { 3 + 16 } else { 3 };
            let read = decode_lockup_duration(&dst[at..]);
            if reaches_expiry {
                let (seconds, used) = read.unwrap();
                assert_eq!(seconds.to_bits(), bits);
                assert_eq!(used, 9);
            } else {
                assert_eq!(read.unwrap_err().to_string(), "custom:invalid Duration");
            }
        }
    }
}
