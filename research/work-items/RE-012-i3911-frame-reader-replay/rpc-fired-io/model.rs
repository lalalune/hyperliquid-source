fn main() {
    let deadline = 20005;
    for codec in 0..2 {
        for tag in 0..2 {
            for progress in 1..9 {
                for delta in -1..=1 {
                    for end in ["d", "e", "x"] {
                        let now = deadline + delta;
                        print!("{codec} {tag} {progress} {delta} {end} install add c11 p11 c22 d11 p22");
                        if now >= deadline {
                            print!(" w22/0/0 {now} 0 1 cancel");
                        } else {
                            print!(" {now} {deadline} 0 cancel remove d22");
                        }
                        if codec == 1 && end == "d" {
                            print!(" decode");
                        }
                        print!(" R 1 {} 0", 9 - progress);
                        let (value, extra, free) = match (end, codec) {
                            ("e", _) => ("eof", "", " 9"),
                            ("x", _) => ("socket", "", " 9"),
                            ("d", 0) => ("616263646566676869", "", ""),
                            ("d", 1) => ("74657374", " 4", " 9"),
                            _ => unreachable!(),
                        };
                        println!(" {value} 9{extra} free{free} 1");
                    }
                }
            }
        }
    }
}
