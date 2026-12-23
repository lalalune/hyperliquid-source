// SPDX-License-Identifier: MIT
use std::io::{self, BufRead};

type Root = [u8; 32];

struct Extensions {
    withdrawals: Option<Root>,
    requests: Option<Root>,
    block_access_list: Option<Root>,
    slot: Option<u64>,
}

fn root(hex: &str) -> Root {
    std::array::from_fn(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
}

fn genesis(time: u64, schedule: &[(u64, u64); 3]) -> Extensions {
    let active = |(kind, start)| kind == 4u64 && time >= start;
    let amsterdam = active(schedule[2]);
    Extensions {
        withdrawals: active(schedule[0])
            .then(|| root("56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421")),
        requests: active(schedule[1])
            .then(|| root("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")),
        block_access_list: amsterdam
            .then(|| root("1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347")),
        slot: amsterdam.then_some(0),
    }
}

fn main() {
    for line in io::stdin().lock().lines() {
        let v: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|x| x.parse().unwrap())
            .collect();
        let h = genesis(v[0], &std::array::from_fn(|i| (v[1 + 2 * i], v[2 + 2 * i])));
        for field in [h.withdrawals, h.requests, h.block_access_list] {
            if let Some(bytes) = field {
                for b in bytes {
                    print!("{b:02x}");
                }
            } else {
                print!("-");
            }
            print!(" ");
        }
        println!("{}", h.slot.map_or("-".to_string(), |x| x.to_string()));
    }
}
