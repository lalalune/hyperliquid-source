use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let fields: Vec<i64> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let [state, _, pending, budget, remaining, socket_error] = fields[..] else {
            panic!()
        };
        let deadline = 31 + if state == 0 { 5 } else { 60 };
        let mut history = Vec::new();
        let fd = 37;
        let mut task = 0x7000;
        for poll in 0..pending {
            let flag = u8::from(poll == 0 || budget == 0 || remaining != 0);
            let caller_pending = 4;
            let stream_states = "3343";
            let connector_states = "3333";
            history.push(format!(
                "{fd}{flag}{caller_pending}{stream_states}{connector_states}"
            ));
            task += 16;
        }
        let (edge, payload) = if socket_error == 0 {
            (0x5ab403b, 0)
        } else {
            (0x5ab407a, (socket_error << 32) | 2)
        };
        println!(
            "{} {task} {deadline} {fd} 1 4 4 {edge:#x} {payload}",
            history.join(",")
        );
    }
}
