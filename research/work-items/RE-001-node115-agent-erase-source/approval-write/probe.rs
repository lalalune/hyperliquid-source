use node115_agent_erase_state::{Allowance, Moment, apply_approval};
use node115_nonce_key_decode::{
    decode_key,
    sequence::pending::{
        main_agent::MainAgent,
        main_map::{Tracker, read_agent_tracker},
        removal_time,
    },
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
        let mut parts = line.split('\t');
        let mut take = || parts.next().unwrap();
        let user = decode_key(take().as_bytes()).unwrap();
        let now = Moment::new(
            take().parse().unwrap(),
            take().parse().unwrap(),
            take().parse().unwrap(),
        )
        .unwrap();
        let name = match take() {
            "" => None,
            n => Some(n.to_owned()),
        };
        let address = decode_key(take().as_bytes()).unwrap();
        let valid_until = match take() {
            "" => None,
            t => Some(removal_time(t.as_bytes()).unwrap()),
        };
        let allowance = match take() {
            "member" => Allowance::ChainMember,
            v => Allowance::Volume(v.parse().unwrap()),
        };
        let mut state = decode(take());
        let mut expected = decode(take());
        let result = apply_approval(
            &mut state,
            user,
            name,
            MainAgent {
                address,
                valid_until,
            },
            now,
            allowance,
        );
        for t in [&mut state, &mut expected] {
            t.agents.linked.agent_to_user.sort_unstable();
        }
        assert_eq!(state, expected, "post-state {i}");
        println!("{} {}", result.0, result.1.unwrap_or_default());
    }
}
