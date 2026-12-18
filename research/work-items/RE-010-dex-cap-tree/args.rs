// MIT. Newtype hypotheses for the cap diagnostic argument adapters.
use primitive_types::H160;
use std::num::NonZeroU32;

macro_rules! formatted {
    ($name:ident, $ty:ty, $format:literal) => {
        pub struct $name($ty);
        impl Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
                write!(f, $format, self.0)
            }
        }
    };
}

formatted!(AssetId, u32, "{}");
formatted!(Nonce, u64, "{}");
formatted!(Leverage, NonZeroU32, "{}");
formatted!(Market, String, "{}");
formatted!(Vault, H160, "{:?}");

pub struct Account(H160);
impl Display for Account {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{:?}", self.0)
    }
}
formatted!(Address, Account, "{}");

pub enum Pause {
    Upgrade,
    Congestion,
}
impl Display for Pause {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Upgrade => write!(f, "immediately after network upgrade"),
            Self::Congestion => write!(f, "during extreme L1 congestion"),
        }
    }
}

// Partial diagnostic projection from RE-005-node115-action-eth-display.
impl Display for Eth {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match &self.1 {
            Inner::I21(s) | Inner::I27(s) => f.write_str(s),
            Inner::I29(s) => write!(f, "Revm error: {}", s),
            Inner::I30(s) => write!(f, "Invalid bytecode: {}", s),
            Inner::I36(e) => Display::fmt(e, f),
            _ => Err(fmt::Error),
        }
    }
}
