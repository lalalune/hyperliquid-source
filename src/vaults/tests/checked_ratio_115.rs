//! Replays rows interpreted from node #115's `vault::checked_ratio` (`0x14ca350`)
//! (RE-001-node115-vaults-behavior-vectors).

use vaults::checked_ratio;

fn bits(text: &str) -> u64 {
    u64::from_str_radix(text.trim_start_matches("0x"), 16).unwrap()
}

#[test]
fn checked_ratio_matches_interpreted_binary_rows() {
    let mut checked = 0;
    let mut accepted = 0;
    for row in include_str!("checked_ratio_115.tsv").lines().skip(1) {
        let field: Vec<&str> = row.split('\t').collect();
        let numerator = f64::from_bits(bits(field[0]));
        let denominator = f64::from_bits(bits(field[1]));
        let got = checked_ratio(numerator, denominator);
        match field[2] {
            "0" => assert!(got.is_none(), "{row}: {got:?}"),
            "1" => {
                let got = got.unwrap_or_else(|| panic!("{row}: rejected"));
                assert_eq!(got.to_bits(), bits(field[3]), "{row}");
                accepted += 1;
            }
            other => panic!("bad tag {other}"),
        }
        checked += 1;
    }
    assert_eq!(checked, 3121);
    assert!(accepted > 100, "too few accepted rows: {accepted}");
}
