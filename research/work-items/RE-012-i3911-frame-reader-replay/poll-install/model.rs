fn main() {
    for reader in ["rpc", "listener"] {
        for body in 0..=1 {
            for tag in 0..=1 {
                for budget in 0..=1 {
                    let id = format!("{reader} {body} {tag} {budget}");
                    let mut refs = (1u64 << 32) - body;
                    let mut saved = None;
                    for data in [11, 22, 33] {
                        if saved.is_none() {
                            println!("{id} retain {refs}");
                            refs += 1;
                            let (offset, seconds, elapsed_ms) = if body == 1 {
                                (0x180, 20, 5)
                            } else {
                                (0x168, 40, 2)
                            };
                            let tick = seconds * 1000 + elapsed_ms;
                            println!("{id} insert {offset} {tick}");
                        }
                        println!("{id} clone {data} 1");
                        if let Some(old) = saved.replace(data) {
                            println!("{id} drop {old} 0");
                        }
                        println!("{id} pending {} {data} 0 {refs}", (128 << 8) | budget);
                    }
                    if reader == "rpc" {
                        println!("{id} drop {} 0", saved.take().unwrap());
                        refs -= 2;
                        println!("{id} cancel {refs} {} 0 0", u64::MAX);
                    }
                }
            }
        }
    }
}
