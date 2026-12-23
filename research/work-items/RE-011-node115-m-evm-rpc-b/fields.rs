// MIT. AccountOverride wire spellings from the RE-011 stream F visitor.
// Serde lists aliases in lexical order within each field.
#![no_std]
#[no_mangle]
pub static ACCOUNT_OVERRIDE_FIELDS: [&str; 7] = [
    "balance", "nonce", "code", "state", "stateDiff",
    "MovePrecompileToAddress", "movePrecompileToAddress",
];
