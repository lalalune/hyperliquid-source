use dex_registry::registry::{AssetRegistration, AssetRegistrationRoute, RegistryError};
use std::io;

fn main() {
    let mut counts = [0; 3];
    for line in io::stdin().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let flag = fields.next().unwrap().parse().unwrap();
        let value = fields.next().unwrap().parse().unwrap();
        let state = fields.next().unwrap().parse().unwrap();
        let hex = fields.next().unwrap();
        let caller =
            std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap());
        let expected: u16 = fields.next().unwrap().parse().unwrap();
        let registration = AssetRegistration {
            route: AssetRegistrationRoute::PrepareNew,
            caller,
            deployer: caller,
        };
        let (bucket, actual) = match registration.check_helper_prefix(flag, value, state) {
            Ok(()) => (0, 0x1a2),
            Err(RegistryError::RegistrationValueTooLarge) => (1, 0x154),
            Err(RegistryError::RegistrationContextAbsent) => (2, 0x190),
            other => panic!("{other:?}"),
        };
        assert_eq!(actual, expected, "{line}");
        counts[bucket] += 1;
    }
    assert_eq!(counts.iter().sum::<usize>(), 4536);
    println!("matched=4536/4536 counts(0x1a2,0x154,0x190)={counts:?}");
}
