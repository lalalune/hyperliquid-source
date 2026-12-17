use node115_element_builder::ReservePatch;
use std::io::{self, BufRead};

fn main() {
    for row in io::stdin().lock().lines() {
        let row = row.unwrap();
        let mut fields = row.split_whitespace().map(|v| match v {
            "-" => None,
            _ => Some(v.parse().unwrap()),
        });
        let patch = ReservePatch {
            borrow_mint_cap: fields.next().unwrap(),
            supply_mint_cap: fields.next().unwrap(),
            borrow_user_mint_cap: fields.next().unwrap(),
            supply_user_mint_cap: fields.next().unwrap(),
            ..Default::default()
        };
        assert!(fields.next().is_none());
        let mut out = [0xa5; 16];
        if let Err(error) = patch.check_caps() {
            error.write_prefix(&mut out);
        }
        println!("{:032x}", u128::from_be_bytes(out));
    }
}
