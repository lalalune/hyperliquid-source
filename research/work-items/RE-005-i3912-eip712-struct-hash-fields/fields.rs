// RE-005 / #3912: out-of-line token helpers called through the GOT by node #115 struct hashes. MIT.
use ethers_core::abi::Token;

#[inline(never)]
pub fn agent_name_token(name: &Option<String>) -> Token {
    Token::String(name.clone().unwrap_or_default().to_string())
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

