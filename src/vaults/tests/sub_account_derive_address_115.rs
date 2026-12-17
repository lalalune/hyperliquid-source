//! Replays rows interpreted from node #115's `SubAccountTracker::new_sub_account_user`
//! (`0x366aca0..0x366af57`, RE-001-node115-vaults-behavior-subaccount).

use vaults::sub_account::derive_sub_account_address;
use vaults::Address;

fn parse_addr(hex: &str) -> Address {
    assert_eq!(hex.len(), 40, "expected 20-byte hex address: {hex}");
    let mut out = [0u8; 20];
    for i in 0..20 {
        out[i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

#[test]
fn derive_sub_account_address_matches_interpreted_binary_rows() {
    let mut checked = 0usize;
    for row in include_str!("sub_account_derive_address_115.tsv")
        .lines()
        .skip(1)
    {
        let fields: Vec<&str> = row.split('\t').collect();
        assert_eq!(fields.len(), 9, "unexpected row format: {row}");
        let master = parse_addr(fields[0]);
        let present = fields[1] == "1";
        let existing_count: u64 = fields[2].parse().unwrap();
        let effective_count = if present { existing_count } else { 0 };
        let year: i32 = fields[3].parse().unwrap();
        let ordinal: u32 = fields[4].parse().unwrap();
        let secs: u32 = fields[5].parse().unwrap();
        let nanos: u32 = fields[6].parse().unwrap();
        let want_tag = u16::from_str_radix(fields[7].trim_start_matches("0x"), 16).unwrap();
        let want_addr = parse_addr(fields[8]);

        let (got_tag, got_addr) =
            derive_sub_account_address(master, effective_count, year, ordinal, secs, nanos);
        assert_eq!(got_tag, want_tag, "row {checked}: {row}");
        assert_eq!(got_addr, want_addr, "row {checked}: {row}");
        checked += 1;
    }
    assert_eq!(checked, 51);
}
