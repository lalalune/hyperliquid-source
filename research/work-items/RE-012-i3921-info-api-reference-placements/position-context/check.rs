mod position;
use position::PositionContext;
fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let asset = fields.next().unwrap().parse().unwrap();
        let guard = fields.next().unwrap().parse().unwrap();
        let data: Vec<u8> = fields
            .next()
            .unwrap()
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        let ctx = PositionContext {
            record: 64,
            builtin_base: 0x64fb8f0,
            guard,
        };
        let mut trace = String::new();
        let result = ctx.project(
            data[..60].try_into().unwrap(),
            asset,
            |a| data.get(a as usize..),
            |state, direct, index, user| {
                assert_eq!(
                    (state, direct, index, user),
                    (256, 5504, asset / 10000, &[42; 20])
                );
                trace.push('z');
                250000
            },
            |addr, user| {
                assert_eq!(user, &[42; 20]);
                print!("{addr} ");
                -100000
            },
        );
        print!("{trace}-");
        match result {
            Ok(None) => println!("flat"),
            Ok(Some(r)) => println!(
                "{} {} {} {}",
                r.product,
                r.balance,
                r.margin.map_or(0, |m| m.amount),
                r.price.map_or(0, f64::to_bits)
            ),
            Err(e) => println!("{e:?}"),
        }
    }
}
