//! The signer addresses of each chain.
use std::collections::BTreeSet;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Chain {
    Local,
    Sandbox,
    Testnet,
    Mainnet,
}

pub type Address = [u8; 20];

const fn hex(text: &str) -> Address {
    const fn digit(c: u8) -> u8 {
        if c >= b'a' { c - b'a' + 10 } else { c - b'0' }
    }
    let (text, mut out, mut i) = (text.as_bytes(), [0; 20], 0);
    while i < 20 {
        out[i] = digit(text[2 * i]) << 4 | digit(text[2 * i + 1]);
        i += 1;
    }
    out
}

const SANDBOX_1: Address = hex("e8ea5ea785619f4d20b34b34ca1d5c5f68fe60a3");
const SANDBOX_2: Address = hex("e5377a540f412e50e3953374e07ab8677138924f");
const TESTNET_1: Address = hex("e92d5afedaf9eab98a70b7b0118b7187c1292c5c");
const TESTNET_2: Address = hex("c25c4a1e3872f4d601d70b5db85604f7039ece56");
const MAINNET_1: Address = hex("58e1b0e63c905d5982324fcd9108582623b8132e");
const MAINNET_2: Address = hex("263294039413b96d25e4173a5f7599f8b3801504");
const MAINNET_3: Address = hex("ef2364db5db6f5539aa0bc111771a94ee47637fc");
const MAINNET_4: Address = hex("da6816df552c3f9e0fb64979fb357800d690d79b");

macro_rules! address_set {
    ($($row:expr),*) => {{
        let mut set = BTreeSet::new();
        $(set.insert($row);)*
        set
    }};
}

/// The signers of one chain. The local chain has none and asks for them only by mistake.
pub fn signers(chain: Chain) -> BTreeSet<Address> {
    match chain {
        Chain::Local => panic!("non-testing local chain"),
        Chain::Sandbox => address_set!(SANDBOX_1, SANDBOX_2),
        Chain::Testnet => address_set!(TESTNET_1, TESTNET_2),
        Chain::Mainnet => address_set!(MAINNET_1, MAINNET_2, MAINNET_3, MAINNET_4),
    }
}

/// Another user of the set's insertion, so that it stays out of line. Not compared.
pub fn collect(rows: &[Address]) -> BTreeSet<Address> {
    let mut set = BTreeSet::new();
    for row in rows {
        set.insert(*row);
    }
    set
}
