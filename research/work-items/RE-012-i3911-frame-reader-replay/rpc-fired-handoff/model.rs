fn main() {
    for codec in 0..2 {
        for tag in 0..2 {
            for header in 1..5 {
                for delta in -1..=1 {
                    for skew in -1..=1 {
                        let now = 40002 + delta;
                        let deadline = now + skew;
                        let delay = deadline - 20005;
                        for bytes in [0, 1, 8, 9] {
                            print!("{codec} {tag} {header} {delta} {delay} {bytes} 40002 install add c11 p11 c22 d11 p22");
                            if delta < 0 {
                                print!(" {now} 40002 0 cancel remove d22 detached");
                            } else {
                                print!(" w22/0/0 {now} 0 1 cancel detached");
                            }
                            let left = 5 - header;
                            if bytes == 9 {
                                if codec == 1 {
                                    println!(" decode R 1 {left} 9 9 9 4 free 9 74657374 0 1");
                                } else {
                                    println!(" R 1 {left} 9 9 9 free 616263646566676869 0 1");
                                }
                                continue;
                            }
                            print!(" body {deadline} install add c33");
                            let retry = if bytes == 0 {
                                String::new()
                            } else {
                                format!(" {}", 9 - bytes)
                            };
                            if deadline <= now {
                                println!(" cancel d33 R 1 {left} 9{retry} 9 9 free 9 timeout 0 1");
                            } else {
                                let signal = i32::from(delta >= 0);
                                println!(
                                    " P 5 {left} 9{retry} 9 9 free cancel remove d33 {signal} 1"
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}
