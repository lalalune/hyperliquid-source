use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut args = line.split_whitespace();
        let hex = |s: &str| {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect::<Vec<_>>()
        };
        let address = hex(args.next().unwrap()).try_into().unwrap();
        let seed = args.next().unwrap().parse().unwrap();
        let cap = args.next().unwrap().parse().unwrap();
        let reserve = args.next().unwrap().parse().ok();
        let marks: Vec<[u8; 96]> = hex(args.next().unwrap())
            .chunks_exact(96)
            .map(|r| r.try_into().unwrap())
            .collect();
        let rows = args.map(|s| {
            let p = hex(s);
            Ok((
                u64::from_le_bytes(p[..8].try_into().unwrap()),
                p[8..68].try_into().unwrap(),
            ))
        });
        let result = reserve_fold::quantity(
            address,
            seed,
            rows,
            &marks,
            cap,
            |key| {
                assert_eq!(key, address);
                print!("Read ");
                reserve
            },
            |event| print!("{event:?} "),
        );
        println!("{result:?}");
    }
}
