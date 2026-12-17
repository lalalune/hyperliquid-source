//! Rows interpreted from node #115 0x154cd10 (RE-001-node115-even-leaf-emulation).

use node115_ready_identity::{Key, ready_contains};

type Owned = (Vec<u8>, u32, u64);

fn parse(text: &str) -> Owned {
    let part: Vec<&str> = text.split(':').collect();
    let hex = part[0].trim_matches('-');
    let bytes = (0..hex.len() / 2)
        .map(|at| u8::from_str_radix(&hex[2 * at..2 * at + 2], 16).unwrap())
        .collect();
    (bytes, part[1].parse().unwrap(), part[2].parse().unwrap())
}

fn view(owned: &Owned) -> Key<'_> {
    Key {
        bytes: &owned.0,
        word: owned.1,
        token: owned.2,
    }
}

#[test]
fn scan_matches_target_rows() {
    let mut checked = 0;
    for row in include_str!("target_emulation.tsv").lines().skip(1) {
        let field: Vec<&str> = row.split('\t').collect();
        let key = parse(field[2]);
        let rows: Vec<Owned> = field[3]
            .split(' ')
            .filter(|text| *text != "-")
            .map(parse)
            .collect();
        let result = ready_contains(
            field[0].parse().unwrap(),
            field[1].parse().unwrap(),
            rows.iter().map(view),
            &view(&key),
        );
        let outcome = match result {
            Some(true) => "found",
            Some(false) => "absent",
            None => "borrow",
        };
        assert_eq!(outcome, field[4], "{row}");
        checked += 1;
    }
    assert_eq!(checked, 322);
}
