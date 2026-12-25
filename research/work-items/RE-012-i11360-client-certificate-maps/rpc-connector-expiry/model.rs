use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let fields: Vec<i64> = line
            .unwrap()
            .split_whitespace()
            .map(|v| v.parse().unwrap())
            .collect();
        let [_, _, pending, mut fd, mut len, errno, tag]: [i64; 7] = fields.try_into().unwrap();
        let (mut refs, mut shared, mut queued, mut error) = (3, 10, 0, 0);
        let mut events = Vec::new();
        let mut stop = "0x5a86a90";
        if pending == 0 {
            stop = "0x5a67157";
            if fd != u32::MAX as i64 {
                events.push(format!("del{},2,{fd},0", 71 + tag));
                if errno != 0 {
                    error = (errno << 32) | 2;
                }
                len += 1;
                queued = 1;
                refs += 1;
                if len == 16 {
                    events.push("wake".into());
                }
                events.push(format!("close{fd}"));
                fd = u32::MAX as i64;
            }
            events.push("release".into());
            refs -= 1;
            shared -= 2;
        }
        let trace = if events.is_empty() {
            "-".into()
        } else {
            events.join("/")
        };
        println!("{stop} {trace} {error} {fd} {len} {len} {refs} {queued} {shared}");
    }
}
