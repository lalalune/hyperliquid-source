use dex_registry::registry::{
    AssetRegistration, AssetRegistrationRoute, CreationInputs, DexRegistry, RegistryError::*,
};
use std::io::{self, Read, Write};
fn main() {
    let registry = DexRegistry::<()>::new();
    let registration = AssetRegistration {
        route: AssetRegistrationRoute::PrepareNew,
        caller: [0; 20],
        deployer: [1; 20],
    };
    let mut buf = [0u8; 0x3ad8];
    let mut stdin = io::stdin().lock();
    let mut out = io::stdout().lock();
    while stdin.read_exact(&mut buf).is_ok() {
        let collateral = u64::from_le_bytes(buf[..8].try_into().unwrap());
        let supported = [collateral];
        let fields =
            CreationInputs::from_exchange(&buf, "Example", collateral, buf[8], &supported).unwrap();
        let tag: u16 = match registry.after_registration_stake(&registration, "xyz", || fields) {
            Ok(AssetRegistrationRoute::PrepareNew) => 0,
            Err(TooManyPerpDexes) => 0xf0,
            Err(UnknownCollateral) => 0xfa,
            Err(RegistrationModeDenied) => 0x91,
            Err(NonzeroCollateralDenied) => 0x101,
            x => panic!("{x:?}"),
        };
        out.write_all(&tag.to_le_bytes()).unwrap();
    }
}
