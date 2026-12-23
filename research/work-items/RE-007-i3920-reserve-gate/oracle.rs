//! Test independent Rust only, using the saved #115 reserve oracle.
mod gate;
use dexreg_ext::L1Err;
use gate::{check_reserve, Row};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    // These are scalar checks around the niche, outside the saved grid.
    // They make no claim about the validity of a complete metadata row.
    for word in [0, 1, (1 << 63) - 1, (1 << 63) + 1, u64::MAX] {
        assert!(check_reserve(&Row::new(15, 7, word)).is_ok());
        assert!(check_reserve(&Row::new(14, 7, word)).is_err());
    }
    assert!(check_reserve(&Row::new(15, 7, 1 << 63)).is_err());
    let path = std::env::args_os().nth(1).expect("oracle.tsv");
    let data = std::fs::read_to_string(path).unwrap();
    let (mut allowed, mut main, mut exhausted) = (0, 0, 0);
    for line in data.lines().filter(|l| l.starts_with("R\t")) {
        let parts: Vec<_> = line.split('\t').collect();
        let ["R", n, u, m, tag, detail] = parts[..] else {
            panic!("invalid record {line}")
        };
        let is_main = match m {
            "1" => true,
            "0" => false,
            _ => panic!("invalid variant"),
        };
        let row = Row::new(
            n.parse().unwrap(),
            u.parse().unwrap(),
            u64::from(is_main) << 63,
        );
        match check_reserve(std::hint::black_box(&row)) {
            Ok(()) => {
                assert_eq!((tag, detail), ("0x1a2", "-"), "{line}");
                allowed += 1;
            }
            Err(L1Err::Msg(message)) => {
                assert_eq!(tag, "0xf0", "{line}");
                assert_eq!(
                    detail.strip_prefix("msg="),
                    Some(message.as_str()),
                    "{line}"
                );
                assert_eq!(message.capacity(), message.len());
                if is_main {
                    main += 1;
                } else {
                    exhausted += 1;
                }
            }
            Err(other) => panic!("unexpected error {other:?}"),
        }
    }
    assert_eq!((allowed, main, exhausted), (765, 6, 711));
    println!("reserve grid 1482 allowed {allowed} main {main} exhausted {exhausted}");
}
