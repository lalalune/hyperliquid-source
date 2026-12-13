#[derive(Copy, Clone, PartialEq)]
#[repr(u8)]
pub enum Chain {
    Local,
    Sandbox,
    Testnet,
    Mainnet,
}
impl std::fmt::Display for Chain {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Self::Local => f.pad("Local"),
            Self::Sandbox => f.pad("Sandbox"),
            Self::Testnet => f.pad("Testnet"),
            Self::Mainnet => f.pad("Mainnet"),
        }
    }
}
