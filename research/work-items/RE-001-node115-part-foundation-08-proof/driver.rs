use node115_packed_millis::restart::RestartState;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let row = line.unwrap();
        let v: Vec<u64> = row.split_whitespace().map(|s| s.parse().unwrap()).collect();
        let mut state = RestartState {
            amount: (v[3] == 1).then_some(v[4]),
            period: v[5].try_into().unwrap(),
            last_bucket: v[6],
            multiplier: v[7],
            value: v[8],
            asset_index: v[9] as usize,
            fallback: v[10],
            pending: v[11].to_le_bytes()[..5].try_into().unwrap(),
            previous: [0xaa; 5],
        };
        let mut out = [0xcc; 32];
        state.restart(
            [v[0] as u32, v[1] as u32, v[2] as u32],
            v[12],
            &[3, v[13] as u8],
            &mut out,
        );
        println!(
            "{} {} {} {} {} {} {}",
            state.amount.is_some() as u8,
            state.amount.unwrap_or(0),
            state.last_bucket,
            state.value,
            hex(&state.pending),
            hex(&state.previous),
            hex(&out)
        );
    }
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
