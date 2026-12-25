use serde::Serialize;

#[derive(Clone, Copy, Serialize)]
pub enum Chain {
    Local,
    Sandbox,
    Testnet,
    Mainnet,
}

pub fn is_default<T: Default + PartialEq>(t: &T) -> bool {
    *t == T::default()
}
