fn main() {
    for (body, (deadline, state, name)) in [(40002, 3, "tcp_bytes"), (20005, 5, "tcp_read_exact")]
        .into_iter()
        .enumerate()
    {
        for tag in 0..2 {
            for start in [0, deadline & !4095, deadline & !63, deadline - 1] {
                for delta in -1..=1 {
                    let now = start.max(deadline + delta);
                    print!("{body} {tag} {start} {delta} install add");
                    let mut saved = None;
                    for id in [11, 22, 33] {
                        if id == 33 {
                            if now >= deadline {
                                print!(" w{}/0/0 {now} 0 1", saved.take().unwrap());
                            } else {
                                print!(" {now} {deadline} 0");
                            }
                        }
                        print!(" c{id}");
                        if let Some(old) = saved.replace(id) {
                            print!(" d{old}");
                        }
                        if id != 33 {
                            print!(" p{id}");
                        }
                    }
                    let last = saved.unwrap();
                    if now >= deadline {
                        println!(" cancel d{last} R 1 {name} 1");
                    } else {
                        println!(" P {state} cancel remove d{last} 1");
                    }
                }
            }
        }
    }
}
