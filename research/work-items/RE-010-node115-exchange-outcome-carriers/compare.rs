//! Compare the exchange's logical return and state with the target trace.
#![forbid(unsafe_code)]

use exchange::{orchestrator::Exchange, outcome::SUCCESS, Address};
use std::io::{self, BufRead};

fn decode<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(s.len(), N * 2);
    std::array::from_fn(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
}

fn hex(record: &[u8]) -> String {
    record.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let entry = fields.next().unwrap();
        let input = fields.next().unwrap();
        let mut exchange = Exchange::new();
        let state = &mut exchange.outcome;
        state.flagged = fields.next().unwrap() == "1";
        let who = fields.next().unwrap();
        let who: Option<Address> = (who != "-").then(|| decode(who));
        state.affected.extend(fields.map(decode::<20>));
        let mut log = "0".to_owned();
        let diagnostic = |before: &exchange::outcome::OutcomeState, code| {
            log = format!(
                "1 {code} {} {}",
                before.flagged as u8,
                before.affected.len()
            );
        };
        let result = match entry {
            "0x2c267b0" => match state.record_preparation(decode(input), who, diagnostic) {
                Ok(data) => format!("{SUCCESS} {}", hex(&data)),
                Err(status) => status.to_string(),
            },
            "0x2c26590" => match state.record_operation(decode(input), who, diagnostic) {
                Ok(data) => format!("0 {}", hex(&data)),
                Err(status) => format!("1 {status}"),
            },
            "0x2c269b0" => state
                .record_status(decode::<1>(input)[0], who, diagnostic)
                .to_string(),
            _ => panic!("unknown entry"),
        };
        print!(
            "{result} {} {log} {}",
            state.flagged as u8,
            state.affected.len()
        );
        for key in &state.affected {
            print!(" {}", hex(key));
        }
        println!();
    }
}
