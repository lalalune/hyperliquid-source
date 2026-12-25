fn main() {
    for (body, tick) in [40002u64, 20005].into_iter().enumerate() {
        for tag in 0..2 {
            for occupied in 0..2 {
                for now in [0, tick & !4095, tick & !63, tick - 1] {
                    let mut level = 0;
                    while (now >> (6 * level)) / 64 != (tick >> (6 * level)) / 64 {
                        level += 1;
                    }
                    let mask = 1u64 << ((tick >> (6 * level)) % 64);
                    print!("{body} {tag} {occupied} {now} install add");
                    let mut waker = None;
                    for id in [11, 22, 33] {
                        if let Some(old) = waker.replace(id) {
                            print!(" d{old}");
                        }
                        print!(" p{id}/{level}/{mask}");
                    }
                    println!(" cancel remove d{} 1", waker.unwrap());
                }
            }
        }
    }
}
