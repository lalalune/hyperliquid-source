use model::{Payload, compare};

fn main() {
    let mut checks = 0;
    for &(tag, mask) in ARMS {
        for n in [0, 1, 19, 20, 21, 32, 65] {
            for m in [0, 1, 19, 20, 21, 32, 65] {
                let x = vec![0; n];
                let y = vec![0xff; m];
                let a = Payload {
                    first: &x,
                    second: &y,
                    tail: [0; 8],
                };
                for bits in 0..=255u8 {
                    let mut b = a;
                    for i in 0..8 {
                        b.tail[i] = (bits >> i) & 1;
                    }
                    assert_eq!(compare(tag, &a, &b), Some(bits & mask == 0));
                    checks += 1;
                }
                for second in [false, true] {
                    let mut v = if second { y.clone() } else { x.clone() };
                    for i in 0..=v.len() {
                        if i == v.len() {
                            v.push(0);
                        } else {
                            v[i] ^= 1;
                        }
                        let b = if second {
                            Payload { second: &v, ..a }
                        } else {
                            Payload { first: &v, ..a }
                        };
                        assert_eq!(compare(tag, &a, &b), Some(false));
                        assert_eq!(compare(tag, &b, &a), Some(false));
                        checks += 2;
                        v[i] ^= 1;
                    }
                }
            }
        }
    }
    println!("{checks} paired comparisons passed");
}
