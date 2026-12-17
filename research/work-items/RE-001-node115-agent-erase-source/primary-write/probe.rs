use node115_agent_erase_state::{Moment, clear_named, write_primary};
use node115_nonce_key_decode::sequence::pending::{
    Words, main_agent::MainAgent, main_map::read_agent_tracker, removal_time,
};
use std::io::{self, BufRead};

fn hex(a: [u8; 20]) -> String {
    a.iter().map(|x| format!("{x:02x}")).collect()
}
fn date(w: Option<Words>) -> String {
    w.map_or("null".into(), |(d, s, n)| format!("[{d},{s},{n}]"))
}
fn agent(a: &MainAgent) -> String {
    format!("\"{}\",{}", hex(a.address), date(a.valid_until))
}
fn main() {
    for line in io::stdin().lock().lines() {
        let row = line.unwrap();
        let mut f = row.split('\t');
        let mut next = || f.next().unwrap();
        let owner = next();
        let user =
            std::array::from_fn(|i| u8::from_str_radix(&owner[2 * i..2 * i + 2], 16).unwrap());
        let now = Moment::new(
            next().parse().unwrap(),
            next().parse().unwrap(),
            next().parse().unwrap(),
        )
        .unwrap();
        let name = next();
        let address = if next() == "0" {
            [0; 20]
        } else {
            std::array::from_fn(|i| 61 + i as u8)
        };
        let valid_until = match next() {
            "" => None,
            x => Some(removal_time(x.as_bytes()).unwrap()),
        };
        let input = next();
        let (mut t, n) =
            read_agent_tracker(input.as_bytes(), 0, 10, &mut Vec::new(), |_, _, _| None).unwrap();
        assert_eq!(n, input.len());
        let saved = &t.agents.linked.state.nonces;
        let nonces = format!("{saved:?}");
        let status = if name.is_empty() {
            write_primary(
                &mut t,
                user,
                MainAgent {
                    address,
                    valid_until,
                },
                now,
            )
        } else {
            clear_named(&mut t, user, name, now)
        };
        assert_eq!(nonces, format!("{:?}", t.agents.linked.state.nonces));
        let main = match t.agents.user_to_main_agent.as_slice() {
            [] => "null".into(),
            [(u, a)] if *u == user => format!("[{}]", agent(a)),
            _ => panic!(),
        };
        let extras = match t.user_to_extra_agents.as_slice() {
            [] => "null".into(),
            [(u, v)] if *u == user => format!(
                "[{}]",
                v.iter()
                    .map(|a| format!("[{:?},{}]", a.name, agent(&a.agent)))
                    .collect::<Vec<_>>()
                    .join(",")
            ),
            _ => panic!(),
        };
        let pending = match t.agents.linked.state.pending.as_slice() {
            [] => "null".into(),
            [(u, set)] if *u == user && set.len() == 1 => {
                let (a, d) = *set.first().unwrap();
                format!("[\"{}\",{}]", hex(a), date(Some(d)))
            }
            _ => panic!(),
        };
        let mut owners = t
            .agents
            .linked
            .agent_to_user
            .into_iter()
            .map(|(a, u)| [hex(a), hex(u)])
            .collect::<Vec<_>>();
        owners.sort();
        println!("[{status},null,{main},{extras},{pending},{owners:?}]");
    }
}
