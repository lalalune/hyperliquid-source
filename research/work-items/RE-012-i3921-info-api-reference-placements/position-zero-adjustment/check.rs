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
            guard: 3,
        };
        match ctx.project_group_value(
            data[..60].try_into().unwrap(),
            asset,
            |a| {
                data.get(
                    if a == 0x64fd9b0 {
                        14500
                    } else if a == 0x64fd958 {
                        14800
                    } else {
                        a as usize
                    }..,
                )
            },
            guard,
            9000,
        ) {
            Ok(Some(r)) => println!(
                "{} {} {} {}",
                r.product,
                r.balance,
                r.margin.unwrap().amount,
                r.price.map_or(0, f64::to_bits)
            ),
            Ok(None) => println!("flat"),
            Err(e) => println!("{e:?}"),
        }
    }
}
