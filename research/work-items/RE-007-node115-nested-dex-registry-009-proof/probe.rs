// Offline probe of the carrier contract. No target objects are linked.
#![forbid(unsafe_code)]
use dexreg_ext::{Clearinghouse, Clearinghouses, L1Err};
use dexreg_l1::clearinghouses::get_by_name;
use std::mem::{align_of, size_of};

fn index(perp: u64) -> usize {
    (perp / 10_000) as usize
}

fn resolve<'a>(
    registry: &'a Clearinghouses,
    coin: &str,
    parse: impl FnOnce(&str, &Clearinghouse) -> Result<u64, L1Err>,
) -> Result<(&'a Clearinghouse, u64), L1Err> {
    let prefix = coin.split_once(':').map_or("", |(name, _)| name);
    let found = get_by_name(registry, prefix)?;
    let perp = parse(coin, found)?;
    let row = registry
        .0
        .get(index(perp))
        .ok_or(L1Err::UnknownPdi)
        .unwrap();
    Ok((row, perp))
}

fn main() {
    let empty = Clearinghouses(Vec::new());
    let result = resolve(&empty, "xy:ABC", |_, _| panic!("unexpected parse"));
    assert!(matches!(result, Err(L1Err::UnknownPdi)));
    println!(
        "{} {} {} {} {} {}",
        size_of::<Clearinghouses>(),
        size_of::<Clearinghouse>(),
        size_of::<L1Err>(),
        align_of::<L1Err>(),
        size_of::<Result<&Clearinghouse, L1Err>>(),
        size_of::<Result<u64, L1Err>>()
    );
    for value in [0, 1, 9999, 10000, 10001, 19999, 20000, u64::MAX] {
        println!("{value} {}", index(value));
    }
}
