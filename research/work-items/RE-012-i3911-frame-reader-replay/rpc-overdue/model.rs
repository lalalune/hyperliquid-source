fn slot(time: u64, deadline: u64) -> u64 {
    assert!(deadline > time);
    let level = (63 - (time ^ deadline).leading_zeros()) / 6;
    64 * u64::from(level) + ((deadline >> (6 * level)) & 63)
}

fn main() {
    for tag in 0..2 {
        for sibling in 0..2 {
            for delay in [0, 47, 19995] {
                let tick = 20005 + delay;
                for now in tick - 1..=tick + 1 {
                    let header = slot(now, 40002);
                    for progress in [0, 1, 8] {
                        let left = 9 - progress;
                        let mut reads = String::from("4+9");
                        if progress != 0 {
                            reads.push_str(&format!("+{left}"));
                        }
                        print!("{tag} {sibling} {now} {delay} {progress} i376@40002 1 install add P3 5+4 5 p11@40002/{header}/{sibling} cancel remove d11 1 0 1 0x5ceb0ff i400@{tick} 1 install add ");
                        if tick <= now {
                            println!("cancel d22 1 0 0 0x5a524df R1 {reads} 9 timeout free9 1");
                        } else {
                            let body = slot(now, tick);
                            let shared = if body == header { sibling } else { 0 };
                            println!("P5 {reads} 9 p22@{tick}/{body}/{shared} cancel remove d22 1 0 1 0x5ceb0ff R1 {left} 0 616263646566676869 1");
                        }
                    }
                }
            }
        }
    }
}
