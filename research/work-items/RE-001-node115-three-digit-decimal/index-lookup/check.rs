use decimal::{HeaderLookup::*, HeaderRing};

fn main() {
    let ring = HeaderRing {
        capacity: 0,
        base: u64::MAX - 100,
        head: 0,
        length: 0,
    };
    let rows = std::fs::read_to_string(std::env::args().nth(1).unwrap()).unwrap();
    let mut count = 0;
    for line in rows.lines() {
        let a: Vec<_> = line.split_whitespace().collect();
        count += 1;
        assert_eq!(a[0].parse::<u64>().unwrap(), count);
        let (tag, n, bytes): (u8, u16, &[u8]) = match ring.lookup(count).unwrap() {
            Authority => (2, 0, b""),
            Method(m) => (3, m.into(), b""),
            Path(s) => (5, 0, s),
            Scheme(s) => (4, 0, s),
            Status(s) => (7, s, b""),
            Ordinary { id, value } => (0, id.into(), value),
            Dynamic(_) => unreachable!(),
        };
        let hex: String = bytes.iter().map(|x| format!("{x:02x}")).collect();
        assert_eq!(tag.to_string(), a[2]);
        assert_eq!(n.to_string(), a[3]);
        assert_eq!(if hex.is_empty() { "-" } else { &hex }, a[4]);
    }
    assert_eq!(count, 61);
    let mut cases = 0;
    for capacity in 0..=32 {
        for head in 0..capacity.max(1) {
            for length in 0..=capacity {
                let r = HeaderRing {
                    capacity,
                    head,
                    length,
                    ..ring
                };
                for i in 0..=capacity + 1 {
                    let expected = if i < length {
                        let slot = (head + i) % capacity;
                        Ok(Dynamic(r.base.wrapping_add(8 * slot * 9)))
                    } else {
                        Err(5)
                    };
                    assert_eq!(r.lookup(count + 1 + i), expected);
                    cases += 1;
                }
                for i in [0, u64::MAX] {
                    assert_eq!(r.lookup(i), Err(5));
                    cases += 1;
                }
            }
        }
    }
    println!("{count} static rows and {cases} ring/error cases passed");
}
