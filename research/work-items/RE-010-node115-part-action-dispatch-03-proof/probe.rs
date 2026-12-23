// Read synthetic (fee, signed summary, initial count, existing key) cases.
#[path = "../../../src/node115-builder-approval/system.rs"]
mod system;
use node115_builder_approval::{Address, Users};
use std::io::{self, BufRead};
use system::{approve_system, SystemError};

fn main() {
    let user = [0xa7; 20];
    let builder: Address = core::array::from_fn(|i| 19 - i as u8);
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let fee: u64 = fields.next().unwrap().parse().unwrap();
        let amount: i64 = fields.next().unwrap().parse().unwrap();
        let count: u8 = fields.next().unwrap().parse().unwrap();
        let existing = fields.next().unwrap() == "1";
        let mut users = Users::new();
        for i in 0..count {
            let mut key = builder;
            if i != 0 || !existing {
                key[19] = i + 1 - u8::from(existing);
            }
            users.entry(user).or_default().insert(key, 73);
        }
        let mut payload = [0; 28];
        payload[..8].copy_from_slice(&fee.to_le_bytes());
        payload[8..].copy_from_slice(&builder);
        let mut called = false;
        let summary = |key: &Address| {
            assert_eq!(*key, builder);
            called = true;
            amount
        };
        let result = approve_system(&mut users, user, &payload, Some(summary));
        let status = result.map_or_else(|e| e.status(), |_| 0x1a2);
        let rejected = match result {
            Err(SystemError::InvalidNumber(n)) => n.to_string(),
            _ => "-".into(),
        };
        assert!(users.keys().all(|k| k == &user));
        print!("{status:x} {rejected} {} ", called as u8);
        if let Some(map) = users.get(&user) {
            print!("present");
            for (key, value) in map {
                assert_eq!(key[..19], builder[..19]);
                print!(" {}={value}", key[19]);
            }
            println!();
        } else {
            println!("absent");
        }
    }
}
