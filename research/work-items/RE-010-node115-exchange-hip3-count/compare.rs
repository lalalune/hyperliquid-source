#![forbid(unsafe_code)]
use exchange::{
    clock::ExchangeTime,
    stake_requirement::{count_hip3_perp_dex_units, Hip3DexStakeEntry, Hip3StakeStateTag::*},
    Address,
};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|v| v.parse::<u64>().unwrap());
        let mut read = || fields.next().unwrap();
        let now = std::array::from_fn(|_| read() as u32);
        let user: Address = std::array::from_fn(|_| read() as u8);
        let mut rows = Vec::new();
        let mut entries = Vec::new();
        for _ in 0..read() {
            let marker = read();
            let deployer = std::array::from_fn(|_| read() as u8);
            let tag = read() as u8;
            let deployment = std::array::from_fn(|_| read() as u32);
            rows.push((marker, deployer, tag, deployment));
            entries.push(Hip3DexStakeEntry {
                is_hip3: marker != 1 << 63,
                deployer,
                state_tag: [Active0, DisabledPendingCooldown, Active2, Disabled][tag as usize],
                disabled_at_secs: Some(ExchangeTime::from_words(deployment).unwrap()),
            });
        }
        assert!(fields.next().is_none());
        let results = [false, true].map(|flag| {
            let count = hip_count::evaluate(now, user, flag, &rows);
            let at = ExchangeTime::from_words(now).unwrap();
            assert_eq!(count, count_hip3_perp_dex_units(user, at, flag, &entries));
            count
        });
        println!("{} {}", results[0], results[1]);
    }
}
