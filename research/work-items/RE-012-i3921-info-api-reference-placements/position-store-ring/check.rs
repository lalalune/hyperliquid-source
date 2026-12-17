mod position;
use position::TierStore;

fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let key: u32 = fields.next().unwrap().parse().unwrap();
        let guard = fields.next().unwrap().parse().unwrap();
        let data: Vec<u8> = fields
            .next()
            .unwrap()
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        let store = TierStore {
            context: data[..96].try_into().unwrap(),
            builtin_base: 0x64fb8f0,
            guard,
        };
        let resolve = |a: u64| data.get(a.checked_sub(store.builtin_base)? as usize..);
        let mut p = [0; 60];
        p[4] = 1;
        p[16] = 1;
        p[56..].copy_from_slice(&key.to_le_bytes());
        let mut marks = [[0; 96]];
        marks[0][32..40].copy_from_slice(&2_000_000u64.to_le_bytes());
        let project = |helper| store.project(&p, 0, 0, &marks, &[[0; 32]], helper, resolve);
        assert!(project(None).unwrap().unwrap().margin.is_none());
        match store.select(key, resolve) {
            Err(e) => {
                assert_eq!(
                    project(Some((-100000, 0))),
                    Err(position::CallerStop::Selection(e))
                );
                println!("{e:?}");
            }
            Ok([a, b, c, d]) => {
                print!("{a} {b} {c} {d} ");
                match project(Some((-100000, 0))) {
                    Ok(Some(r)) => println!(
                        "{} {}",
                        r.margin.unwrap().amount,
                        r.price.unwrap().to_bits()
                    ),
                    Err(e) => println!("{e:?}"),
                    _ => panic!(),
                }
            }
        }
    }
}
