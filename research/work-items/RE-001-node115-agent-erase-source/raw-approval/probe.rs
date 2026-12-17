use node115_agent_erase_state::{Allowance, Moment, approval::Approval};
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
        let action = Approval {
            owner,
            key,
            raw_name: name.as_deref(),
            now,
            has_account: take() == "1",
        };
        let allowance = match take() {
            "member" => Allowance::ChainMember,
            v => Allowance::Volume(v.parse().unwrap()),
        };
        let initial = take();
        let mut state = decode(initial);
        if let Some(post) = fields.next() {
            let mut expected = decode(post);
            let (code, limit) = action.apply(&mut state, allowance);
            for t in [&mut state, &mut expected] {
                t.agents.linked.agent_to_user.sort_unstable();
            }
            assert_eq!(state, expected, "post-state {i}");
            println!("{code} {}", limit.unwrap_or_default());
        } else {
            match action.prepare(&state) {
                Err(code) => {
                    let before = decode(initial);
                    assert_eq!(action.apply(&mut state, allowance), (code, None));
                    assert_eq!(state, before);
                    println!("{code}")
                }
                Ok((label, next)) => {
                    assert_eq!(next.address, key);
                    let kind = if label.is_none() {
                        "primary"
                    } else if key == [0; 20] {
                        "remove"
                    } else {
                        "extra"
                    };
                    print!("{kind} ");
                    for b in label.unwrap_or_default().bytes() {
                        print!("{b:02x}");
                    }
                    if kind != "remove"
                        && let Some((d, s, n)) = next.valid_until
                    {
                        print!(" {d} {s} {n}");
                    }
                    println!();
                }
            }
        }
    }
}
