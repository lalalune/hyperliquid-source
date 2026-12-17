//! Replays rows interpreted from node #115's `SubAccountTracker::is_sub_account`
//! (`0x366b040..0x366b0c6`, RE-001-node115-vaults-behavior-subaccount).

use vaults::sub_account::SubAccountTracker;
use vaults::Address;

fn parse_addr(hex: &str) -> Address {
    assert_eq!(hex.len(), 40, "expected 20-byte hex address: {hex}");
    let mut out = [0u8; 20];
    for i in 0..20 {
        out[i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn parse_entries(field: &str) -> Vec<(Address, Address)> {
    if field == "-" {
        return Vec::new();
    }
    field
        .split(',')
        .map(|pair| {
            let (sub, master) = pair.split_once(':').unwrap();
            (parse_addr(sub), parse_addr(master))
        })
        .collect()
}

#[test]
fn is_sub_account_matches_interpreted_binary_rows() {
    let mut checked = 0usize;
    let mut hits = 0usize;
    let mut misses = 0usize;
    for row in include_str!("sub_account_is_sub_account_115.tsv")
        .lines()
        .skip(1)
    {
        let fields: Vec<&str> = row.split('\t').collect();
        assert_eq!(fields.len(), 3, "unexpected row format: {row}");
        let tracker = SubAccountTracker::from_entries(parse_entries(fields[0]));
        let user = parse_addr(fields[1]);
        let want = match fields[2] {
            "0" => {
                misses += 1;
                false
            }
            "1" => {
                hits += 1;
                true
            }
            other => panic!("bad bool tag {other}"),
        };
        assert_eq!(tracker.is_sub_account(&user), want, "row {checked}: {row}");
        checked += 1;
    }
    assert_eq!(checked, 200);
    assert!(hits >= 50, "too few positive rows: {hits}");
    assert!(misses >= 50, "too few negative rows: {misses}");
}
