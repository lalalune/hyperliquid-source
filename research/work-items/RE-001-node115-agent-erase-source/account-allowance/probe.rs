use node115_agent_erase_state::{
    Moment,
    approval::accounts::{Accounts, Mode},
};
use node115_nonce_key_decode::{
    decode_key,
    sequence::pending::main_map::{Tracker, read_agent_tracker},
};
use std::io::{self, BufRead};
fn decode(input: &str) -> Tracker {
    let (state, n) =
        read_agent_tracker(input.as_bytes(), 0, 10, &mut Vec::new(), |_, _, _| None).unwrap();
    assert_eq!(n, input.len());
    state
}
fn main() {
    for (i, line) in io::stdin().lock().lines().enumerate() {
        let line = line.unwrap();
        let mut fields = line.split('\t');
        let mut take = || fields.next().unwrap();
        let owner = decode_key(take().as_bytes()).unwrap();
        let now = Moment::new(
            take().parse().unwrap(),
            take().parse().unwrap(),
            take().parse().unwrap(),
        )
        .unwrap();
        let raw = take();
        let name = (raw != "-").then(|| {
            String::from_utf8(
                raw.as_bytes()
                    .chunks_exact(2)
                    .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
                    .collect(),
            )
            .unwrap()
        });
        let key = decode_key(take().as_bytes()).unwrap();
        let mode = match take() {
            "1" => Mode::One,
            "2" => Mode::Two,
            "3" => Mode::Three,
            _ => panic!(),
        };
        let mut rows = Vec::new();
        for row in take().split_whitespace() {
            let mut split = row.split(',');
            let mut part = || split.next().unwrap();
            rows.push((
                decode_key(part().as_bytes()).unwrap(),
                [part().parse().unwrap(), part().parse().unwrap()],
            ));
        }
        let children = take()
            .split_whitespace()
            .map(|k| (owner, decode_key(k.as_bytes()).unwrap()))
            .collect::<Vec<_>>();
        let accounts = Accounts {
            mode,
            rows: &rows,
            children: &children,
        };
        let original = take();
        let mut state = decode(original);
        let (code, limit, hooks) = accounts.apply(&mut state, owner, key, name.as_deref(), now);
        match take() {
            "extra" => {
                let (allowance, count) = accounts.allowance(owner);
                assert_eq!(hooks, count);
                assert!(matches!(code, 0x56 | 0x1a2));
                println!("bonus {} {hooks}", allowance.bonus());
            }
            "reject" => {
                assert_eq!(state, decode(original));
                println!("reject {code} {hooks}");
            }
            "primary" | "remove" => {
                assert!(matches!(code, 0x5c | 0x1a2));
                println!("skip {hooks}");
            }
            post => {
                let mut expected = decode(post);
                for t in [&mut state, &mut expected] {
                    t.agents.linked.agent_to_user.sort_unstable();
                }
                assert_eq!(state, expected, "post-state {i}");
                println!("write {code} {} {hooks}", limit.unwrap_or_default());
            }
        }
    }
}
