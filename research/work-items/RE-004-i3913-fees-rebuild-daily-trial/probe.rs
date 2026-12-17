use node115_fees::{daily_trial::overlay_daily_trial, selection::{FeeState, StakeRow}};
use std::{io::{self, BufRead}, num::NonZeroU32};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let v: Vec<u64> = line.split_whitespace().map(|s| u64::from_str_radix(s,16).unwrap()).collect();
        let f = |i| f64::from_bits(v[i]);
        let selected = FeeState {rates:[f(2),f(3),f(4),f(5)], level:f(10), factor:0.25, trial:None};
        let old = FeeState {trial:NonZeroU32::new(v[1] as u32).map(|e|(e,[f(6),f(7),f(8),f(9),9.,8.,7.,6.])), ..selected};
        let stake: Vec<StakeRow> = v[11..].chunks_exact(2).map(|p| StakeRow {bps_of_max_supply_staked:f64::from_bits(p[0]),discount:f64::from_bits(p[1])}).collect();
        let result = overlay_daily_trial(selected,&old,&stake,v[0] as u32);
        let mut out = vec![result.record_tag as u64,result.record_day as u64,result.state.trial.map_or(0,|t|t.0.get()) as u64];
        out.extend(result.state.rates.map(f64::to_bits));
        if let Some((_,words)) = result.state.trial { out.extend(words.map(f64::to_bits)); }
        assert_eq!(result.state.level.to_bits(),selected.level.to_bits());
        assert_eq!(result.state.factor.to_bits(),selected.factor.to_bits());
        println!("{}",out.iter().map(|n|format!("{n:x}")).collect::<Vec<_>>().join(" "));
    }
}
