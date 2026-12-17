//! TokenSpec checks at #115 0x3c48c4c..0x3c48ec1, after the existing-asset check.
//! This is a borrowed semantic interface, not the native request/container ABI.
use node115_token_id::TokenSpec;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyError {
    SizeDecimals,
    WeiDecimals,
    UnexpectedDeployer,
    FirstToken,
    SecondToken,
    CanonicalName,
}
impl PolicyError {
    pub fn message(self) -> &'static str {
        match self {
            Self::SizeDecimals => "szDecimals too large",
            Self::WeiDecimals => "weiDecimals must be at least szDecimals + 5",
            Self::UnexpectedDeployer => "unexpected deployer",
            Self::FirstToken => "unexpected first token",
            Self::SecondToken => "unexpected second token",
            Self::CanonicalName => "cannot use canonical name",
        }
    }
}

/// Complete constant-string producer reached through slot 0x64e9668.
#[inline(never)]
pub fn first_token_name() -> String {
    String::from("USDC")
}

/// Validate the spec phase preceding the existing name and ID gates.
/// `index` is state+0x28. `deployer` represents the valid 0/1 option tag at
/// request+0x5c and its twenty payload bytes at +0x5d. `lookup` supplies only
/// the optional twenty-byte result of 0x3cc6780 for the complete TokenSpec.
/// It is called exactly once for reserved names at index >= 2, and never
/// otherwise. Its container implementation and earlier request gates are outside
/// this helper; success does not imply the whole registration is accepted.
pub fn validate_spec_policy<F>(
    spec: &TokenSpec<'_>,
    index: u64,
    deployer: Option<&[u8; 20]>,
    lookup: F,
) -> Result<(), PolicyError>
where
    F: FnOnce(&TokenSpec<'_>) -> Option<[u8; 20]>,
{
    if index != 0 {
        if spec.sz_decimals > 5 {
            return Err(PolicyError::SizeDecimals);
        }
        if spec.wei_decimals < spec.sz_decimals + 5 {
            return Err(PolicyError::WeiDecimals);
        }
    }
    let is_hype = spec.name == "HYPE";
    if is_hype && deployer.is_some() {
        return Err(PolicyError::UnexpectedDeployer);
    }
    if index == 0 {
        let first = first_token_name();
        return if spec.sz_decimals == 8 && spec.wei_decimals == 8 && spec.name == first {
            Ok(())
        } else {
            Err(PolicyError::FirstToken)
        };
    }
    if index == 1 {
        return if spec.name == "PURR" {
            Ok(())
        } else {
            Err(PolicyError::SecondToken)
        };
    }
    let reserved = matches!(spec.name, "PURR" | "USDC" | "USDT" | "USDH" | "USD")
        || spec.name.starts_with("HL")
        || (spec.name.starts_with("HYP") && !is_hype);
    if reserved {
        let owner = lookup(spec);
        if owner
            .as_ref()
            .zip(deployer)
            .is_none_or(|(owner, supplied)| owner != supplied)
        {
            return Err(PolicyError::CanonicalName);
        }
    }
    Ok(())
}
