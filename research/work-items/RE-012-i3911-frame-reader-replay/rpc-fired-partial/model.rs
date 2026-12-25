fn main() {
    for codec in 0..2 {
        for tag in 0..2 {
            for prior in 1..8 {
                for delta in -1..=1 {
                    for added in 1..9 - prior {
                        let tick = 20005 + delta;
                        let filled = prior + added;
                        print!("{codec} {tag} {prior} {delta} {added} filled{prior} install add c11 p11 filled{prior} c22 d11 p22");
                        let capacity = 9 - prior;
                        let remaining = 9 - filled;
                        if delta < 0 {
                            println!(" {tick} 20005 0 filled{filled} c33 d22 P 5 {capacity} {remaining} 0 14 9 free cancel remove d33 1");
                        } else {
                            println!(" w22/0/0 {tick} 0 1 filled{filled} c33 cancel d33 R 1 {capacity} {remaining} 0 14 9 free 9 timeout 1");
                        }
                    }
                }
            }
        }
    }
}
