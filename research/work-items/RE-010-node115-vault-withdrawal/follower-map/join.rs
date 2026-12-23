//! Offline composition of the two existing crates. Only synthetic records.
use node115_abci::state::state_guards::GuardError;
use node115_abci::state::state_vaults::decode_vault_lockups;
use std::path::PathBuf;
use vaults::followers::{FollowerLockup, FollowerMap, NaiveTimestamp};

fn main() {
    let root = PathBuf::from(std::env::args_os().nth(1).unwrap());
    let mut counts = [0; 3];
    for line in include_str!("maps.tsv").lines().skip(1) {
        let cells: Vec<_> = line.split('\t').collect();
        let data = std::fs::read(root.join(format!("{}.rmp", cells[2]))).unwrap();
        let result = decode_vault_lockups(&data);
        if cells[3] == "duplicate" {
            assert_eq!(result.unwrap_err(), GuardError::DuplicateKey);
            counts[0] += 1;
            continue;
        }
        let (vault, used) = result.unwrap();
        assert_eq!(used, data.len());
        let mut rows = Vec::new();
        let mut ids = cells[4].split(',').filter(|s| *s != "-");
        for (key, value) in vault.user_states {
            let i = ids.next().unwrap().parse::<u16>().unwrap();
            let mut expected = [0; 20];
            expected[0] = (i % 2) as u8;
            expected[18..].copy_from_slice(&(i / 2).to_be_bytes());
            assert_eq!(key.0, expected);
            assert_eq!(value.ownership.fraction.0, f64::from(i % 128).to_bits());
            assert_eq!(value.ownership.basis.0, u64::from(i + 25));
            assert_eq!(value.net_ledger_change.0, -i64::from(i));
            assert_eq!(value.vault_entry_time.nanoseconds, 7);
            let last = value.last_deposit_time;
            let lockup_start = NaiveTimestamp {
                date_raw: last.date.packed,
                secs: last.seconds_of_day,
                nanos: last.nanoseconds,
            };
            rows.push((key.0, FollowerLockup { lockup_start }));
            counts[1] += 1;
        }
        assert_eq!(ids.next(), None);
        let mut keys: Vec<_> = rows.iter().map(|v| v.0).collect();
        let mut upper = [0; 20];
        upper[19] = 255;
        keys.extend([[0; 20], upper]);
        let followers = FollowerMap::try_from(rows).unwrap();
        let mut outcomes = cells[5].split(',');
        for key in keys {
            let t = followers.lockup_until(&key, f64::from_bits(vault.lockup_duration.0));
            assert_eq!(t.date_raw, NaiveTimestamp::UNIX_EPOCH.date_raw);
            let stamp = u64::from(t.secs) * 1_000_000_000 + u64::from(t.nanos);
            assert_eq!(stamp.to_string(), outcomes.next().unwrap());
            counts[2] += 1;
        }
        assert_eq!(outcomes.next(), None);
    }
    assert_eq!(counts, [6, 800, 848]);
    println!("6 duplicate refusals, 800 balances, 848 expiry queries matched");
}
