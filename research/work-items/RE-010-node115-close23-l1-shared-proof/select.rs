use std::{collections::BTreeSet, sync::LazyLock};

type Addresses = BTreeSet<[u8; 20]>;

extern "Rust" {
    fn sandbox() -> Addresses;
    fn testnet() -> Addresses;
    fn mainnet() -> Addresses;
    fn extended() -> Addresses;
    #[link_name = "select_chain"]
    fn base(tag: Chain) -> &'static Addresses;
}

static SANDBOX: LazyLock<Addresses> = LazyLock::new(|| unsafe { sandbox() });
static TESTNET: LazyLock<Addresses> = LazyLock::new(|| unsafe { testnet() });
static MAINNET: LazyLock<Addresses> = LazyLock::new(|| unsafe { mainnet() });
static EXTENDED: LazyLock<Addresses> = LazyLock::new(|| unsafe { extended() });

#[repr(u8)]
pub enum Chain {
    Local,
    Sandbox,
    Testnet,
    Mainnet,
}

#[no_mangle]
#[inline(never)]
pub fn select_chain(chain: Chain) -> &'static Addresses {
    match chain {
        Chain::Local => panic!("invalid chain"),
        Chain::Sandbox => &SANDBOX,
        Chain::Testnet => &TESTNET,
        Chain::Mainnet => &MAINNET,
    }
}

#[no_mangle]
pub fn exempt(tag: Chain) -> &'static Addresses {
    if matches!(tag, Chain::Mainnet) {
        &EXTENDED
    } else {
        unsafe { base(tag) }
    }
}
