fn slot(time: u64, deadline: u64) -> u64 {
    assert!(deadline > time);
    let level = (63 - (time ^ deadline).leading_zeros()) / 6;
    64 * u64::from(level) + ((deadline >> (6 * level)) & 63)
}

fn main() {
    for tag in 0..2 {
        for sibling in 0..2 {
            for (now, delay) in [
                (0, 0),
                (0, 19997),
                (39936, 19994),
                (39936, 19995),
                (40000, 19996),
                (40000, 19997),
                (40000, 19998),
            ] {
                let header = slot(now, 40002);
                let body_tick = 20005 + delay;
                let body = slot(now, body_tick);
                let shared = if body == header { sibling } else { 0 };
                for progress in [0, 1, 8] {
                    let left = 9 - progress;
                    let extra = if progress == 0 {
                        String::new()
                    } else {
                        format!("+{left}")
                    };
                    println!("{tag} {sibling} {now} {delay} {progress} i376@40002 1 install add P3 5+4 5 p11@40002/{header}/{sibling} cancel remove d11 1 i400@{body_tick} 1 install add P5 4+9{extra} 9 p22@{body_tick}/{body}/{shared} cancel remove d22 1 R1 {left} 0 616263646566676869 1");
                }
            }
        }
    }
}
