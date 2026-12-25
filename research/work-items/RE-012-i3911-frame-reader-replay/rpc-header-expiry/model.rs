fn main() {
    for tag in 0..2 {
        for timed in 0..2 {
            for now in [40001, 40002, 40003] {
                for progress in 0..5 {
                    let reads = match progress {
                        0 => String::from("5"),
                        n => format!("5+{}", 5 - n),
                    };
                    for end in ["p", "e", "x"] {
                        print!("{tag} {timed} {now} {progress} {end} ");
                        let (state, outcome, restored) = match end {
                            "e" => ("R1", "eof", 1),
                            "x" => ("R1", "socket", 1),
                            "p" if timed == 0 => ("P4", "pending", 1),
                            "p" => {
                                print!("i376@40002 1 install add ");
                                if now < 40002 {
                                    ("P3", "pending", 0)
                                } else {
                                    print!("cancel d11 1 0 0 0x5a524df ");
                                    ("R1", "timeout", 1)
                                }
                            }
                            _ => unreachable!(),
                        };
                        println!("{state} {reads} 5 {outcome} 0 0 {restored}");
                    }
                }
            }
        }
    }
}
