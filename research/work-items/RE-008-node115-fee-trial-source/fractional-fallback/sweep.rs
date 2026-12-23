use node115_fee_trial::{start, Date, Outcome, State};
use std::io::{self, BufRead};

fn main() {
    let mut count = 0;
    let mut state = State {
        default_rates: [1.; 4],
        templates: vec![[0.; 4]],
        disabled: 0,
        alternatives: vec![],
        discounts: vec![],
        users: Default::default(),
    };
    let date = Date::from_ce_days(719163).unwrap();
    for row in io::stdin().lock().lines() {
        let row = row.unwrap();
        let (text, hex) = row.split_once(' ').unwrap();
        let bits = u64::from_str_radix(hex, 16).unwrap();
        state.users.clear();
        let field = count % 4;
        let mut inputs = ["0"; 4];
        inputs[field] = text;
        state.templates[0] = [0.; 4];
        state.templates[0][field] = f64::from_bits(bits);
        let status = start(&mut state, [1; 20], date, inputs, &[]);
        assert_eq!(status, Outcome::Status(0x1a2), "{row}");
        let trial = state.users[&[1; 20]].custom.as_ref().unwrap();
        assert_eq!(trial.requested[field].to_bits(), bits, "{row}");
        count += 1;
    }
    println!("matched {count} selected templates and stored bit patterns");
    assert!(count > 8000);
}
