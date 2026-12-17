use dex_registry::registry::{AssetRegistration, AssetRegistrationRoute, RegistryError};
fn main() {
    let mut counts = [0; 2];
    let row = AssetRegistration {
        route: AssetRegistrationRoute::PrepareNew,
        caller: [1; 20],
        deployer: [1; 20],
    };
    for line in std::io::stdin().lines() {
        let v: Vec<u16> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let actual = match row.check_creation_class(v[1] as u8, v[2] as u8, |_| v[0] as u8) {
            Ok(()) => 0,
            Err(RegistryError::RegistrationClassDenied) => 0x180,
            e => panic!("{e:?}"),
        };
        assert_eq!(actual, v[3], "{v:?}");
        counts[usize::from(actual != 0)] += 1;
    }
    assert_eq!(counts.iter().sum::<usize>(), 6400);
    println!("matched [continue, denied] {counts:?}");
}
