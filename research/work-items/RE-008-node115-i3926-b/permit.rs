// SPDX-License-Identifier: MIT
// Independent sequential model. Events name observable operations, not instructions.
fn main() {
    for retry in [false, true] {
        for contended in [false, true] {
            for parked in [false, true] {
                for queue in ["", "1", "2", "11", "12", "01", "00", "02", "10"] {
                    for callbacks in 0..(1 << queue.len()) {
                        let mut events = vec!["pop"];
                        if retry {
                            events.extend(["register", "pop"]);
                        }
                        events.push("try");
                        if contended {
                            events.push("lock_slow");
                        }
                        events.push("release");
                        let mut available = 1;
                        let mut wake = Vec::new();
                        for (i, digit) in queue.bytes().enumerate() {
                            let need = digit - b'0';
                            let grant = need.min(available);
                            available -= grant;
                            events.push("assign");
                            if grant < need {
                                break;
                            }
                            events.push(if i + 1 == queue.len() {
                                "last"
                            } else {
                                "unlink"
                            });
                            events.push("take");
                            if callbacks & (1 << i) != 0 {
                                events.push("buffer");
                                wake.push("wake");
                            }
                        }
                        if available > 0 {
                            events.push("credit");
                        }
                        events.push("unlock");
                        if parked {
                            events.push("unlock_slow");
                        }
                        events.extend(wake);
                        events.push("publish");
                        println!(
                            "{} {} {} {queue} {callbacks} {}",
                            retry as u8,
                            contended as u8,
                            parked as u8,
                            events.join(",")
                        );
                    }
                }
            }
        }
    }
}
