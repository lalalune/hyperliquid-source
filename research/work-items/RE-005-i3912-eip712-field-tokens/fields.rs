//! Clean-room EIP-712 field token helpers for node #115 (issue 3912). MIT licence.
use ethers_core::abi::Token;

#[inline(never)]
pub fn agent_name_token(name: &Option<String>) -> Token {
    Token::String(name.clone().unwrap_or_default().clone())
}

#[derive(Copy, Clone, PartialEq)]
pub enum Abstraction {
    Default,
    Disabled,
    DexAbstraction,
    UnifiedAccount,
    PortfolioMargin,
}
impl std::fmt::Display for Abstraction {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let name = match self {
            Self::Default => "default",
            Self::Disabled => "disabled",
            Self::DexAbstraction => "dexAbstraction",
            Self::UnifiedAccount => "unifiedAccount",
            Self::PortfolioMargin => "portfolioMargin",
        };
        write!(f, "{}", name)
    }
}


#[inline(never)]
pub fn abstraction_token(a: &Abstraction) -> Token {
    Token::String(a.to_string())
}

/// Build device, not recovered source: a second to_string user in this CGU shares the
/// Display switch table, which keeps LLVM from turning it into a relative lookup table.
#[inline(never)]
pub fn abstraction_string(a: &Abstraction) -> String {
    a.to_string()
}
