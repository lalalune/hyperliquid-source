fn main() {
    for (body, tick) in [40002u64, 20005].into_iter().enumerate() {
        for tag in 0..2 {
            for occupied in 0..2 {
                for now in [0, tick & !4095, tick & !63, tick - 1] {
                    for end in ["ok", "x", "e"] {
                        let mut level = 0;
                        while now >> (6 * (level + 1)) != tick >> (6 * (level + 1)) {
                            level += 1;
                        }
                        let mask = 1u64 << ((tick >> (6 * level)) % 64);
                        let success = end == "ok";
                        let reads = match (body, success) {
                            (0, true) => "4+9",
                            (0, false) => "4",
                            _ => "8",
                        };
                        let result = match end {
                            "ok" => "616263646566676869",
                            "x" => "scripted",
                            _ => "kind37",
                        };
                        let charged = if body == 0 && success { 9 } else { 0 };
                        let allocated = usize::from(body == 1 || success);
                        let freed = allocated - usize::from(success);
                        println!("{body} {tag} {occupied} {now} {end} install add p11/{level}/{mask} cancel remove d11 1 1 {reads} {charged} {result} {allocated} {freed}");
                    }
                }
            }
        }
    }
}
