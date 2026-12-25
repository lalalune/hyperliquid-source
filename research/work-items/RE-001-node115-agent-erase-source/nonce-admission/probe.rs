use node115_agent_erase_state::nonce::Counters;
use node115_nonce_key_decode::sequence::pending::main_map::{Tracker, read_agent_tracker};
use std::io::{self, BufRead};

fn decode(values: &[u64]) -> Tracker {
    let wire = format!(
        r#"[[],[],[],[["{}",[3,7]],["{}",{:?}]],[]]"#,
        "11".repeat(20),
        "ab".repeat(20),
        values
    );
    let (t, n) = read_agent_tracker(wire.as_bytes(), 0, 10, &mut vec![], |_, _, _| None).unwrap();
    assert_eq!(n, wire.len());
    t
}
fn main() {
    let addresses: Vec<[u8; 20]> = std::fs::read_to_string(std::env::args().nth(1).unwrap())
        .unwrap()
        .lines()
        .skip(1)
        .map(|row| {
            let a = row.split_whitespace().nth(1).unwrap();
            std::array::from_fn(|i| u8::from_str_radix(&a[2 * i..2 * i + 2], 16).unwrap())
        })
        .collect();
    let table = addresses[..19].try_into().unwrap();
    let mut state = decode(&[]);
    let mut counters = Counters::default();
    let mut fixed = decode(&[]);
    let mut fixed_counters = Counters::default();
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut f = line.split_whitespace();
        match f.next().unwrap() {
            "S" => {
                let values: Vec<_> = f.map(|x| x.parse().unwrap()).collect();
                state = decode(&values);
                fixed = decode(&values);
            }
            "R" => {
                state = decode(&state.agents.linked.state.nonces[1].values);
                fixed = decode(&fixed.agents.linked.state.nonces[1].values);
            }
            "A" => {
                let mut n = || f.next().unwrap().parse::<u64>().unwrap();
                let window = addresses[n() as usize];
                let nonce = n();
                let now = (
                    std::num::NonZeroI32::new(n() as i32).unwrap(),
                    n() as u32,
                    n() as u32,
                );
                let result = counters.admit(&mut state, [0xab; 20], window, nonce, now, table);
                // The two APIs share no mutable state. Only the reference gets the TSV table.
                let actual = fixed_counters.admit_115(&mut fixed, [0xab; 20], window, nonce, now);
                assert_eq!(actual, result);
                assert_eq!(fixed_counters, counters);
                assert_eq!(fixed, state);
                let rows = &state.agents.linked.state.nonces;
                assert_eq!(rows.len(), 2);
                assert_eq!(rows[0].values, [3, 7]);
                let (tag, a, b) = match result {
                    Ok(()) => (418, 0, 0),
                    Err(e) => (e.tag, e.nonce, e.bound.unwrap_or(0)),
                };
                print!("{tag} {a} {b} {} {}", counters.attempts, counters.accepted);
                for x in &rows[1].values {
                    print!(" {x}");
                }
                println!();
            }
            _ => panic!(),
        }
    }
}
