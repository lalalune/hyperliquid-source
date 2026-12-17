//! Exercise both the emitted layout probes and the exchange crate.
#![forbid(unsafe_code)]
use exchange::bole_reserve::ReserveRecord;
use std::io::{self, BufRead};
use utilization_probe::{equity, utilization, ReserveError};

fn encode(result: Result<u64, ReserveError>) -> String {
    match result {
        Ok(n) => n.to_string(),
        Err(ReserveError::Overflow) => "E3".into(),
        Err(ReserveError::ZeroInputNonZeroOutput) => "E2".into(),
        Err(ReserveError::Insolvency) => "E16".into(),
        Err(other) => panic!("unobserved error {other:?}"),
    }
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        assert_eq!(line.len(), 0x160);
        let record = ReserveRecord(std::array::from_fn(|i| {
            u8::from_str_radix(&line[i * 2..i * 2 + 2], 16).unwrap()
        }));
        let state = record.state();
        let ratio = utilization(&record);
        assert_eq!(
            ratio,
            state.utilization_scaled().map_err(ReserveError::from)
        );
        let value = equity(&record);
        let calls = report::take();
        let mut reports = 0;
        let observed = state.protocol_equity_with_report(|| reports += 1);
        assert_eq!(observed, state.protocol_equity_and_solvency_check());
        assert_eq!(value, observed.map_err(ReserveError::from));
        assert_eq!(calls, reports);
        println!("{} {} {calls}", encode(ratio), encode(value));
    }
}
