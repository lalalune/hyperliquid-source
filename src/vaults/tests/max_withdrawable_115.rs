//! Replays rows interpreted from node #115's `Vault::max_withdrawable` (`0x44abfb0..0x44ac60e`)
//! (RE-001-node115-vaults-behavior-vectors).

use vaults::lifecycle::max_withdrawable_for_user;

fn hex_u64(text: &str) -> u64 {
    u64::from_str_radix(text.trim_start_matches("0x"), 16).unwrap()
}

#[test]
fn max_withdrawable_matches_interpreted_binary_rows() {
    let mut checked = 0usize;
    let mut leader_rows = 0usize;
    let mut follower_rows = 0usize;
    let mut absent_rows = 0usize;
    let mut perps_capped_rows = 0usize;

    for row in include_str!("max_withdrawable_115.tsv").lines().skip(1) {
        let f: Vec<&str> = row.split('\t').collect();
        let total_equity: i64 = f[0].parse().unwrap();
        let is_present = f[1] != "0";
        let share_fraction = f64::from_bits(hex_u64(f[2]));
        let is_leader = f[3] != "0";
        let perps_withdrawable: i64 = f[4].parse().unwrap();
        let want: u64 = f[5].parse().unwrap();

        let got = if !is_present {
            absent_rows += 1;
            0
        } else {
            let uncapped = max_withdrawable_for_user(total_equity, share_fraction, is_leader);
            let cap = perps_withdrawable.max(0) as u64;
            let capped = uncapped.min(cap);
            if cap < uncapped {
                perps_capped_rows += 1;
            }
            if is_leader {
                leader_rows += 1;
            } else {
                follower_rows += 1;
            }
            capped
        };

        assert_eq!(got, want, "{row}");
        checked += 1;
    }

    assert!(checked >= 70, "checked={checked}");
    assert!(leader_rows >= 25, "leader_rows={leader_rows}");
    assert!(follower_rows >= 25, "follower_rows={follower_rows}");
    assert!(absent_rows >= 4, "absent_rows={absent_rows}");
    assert!(perps_capped_rows >= 6, "perps_capped_rows={perps_capped_rows}");
}
