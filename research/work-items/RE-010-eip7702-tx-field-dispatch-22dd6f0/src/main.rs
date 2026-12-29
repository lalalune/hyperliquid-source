#![crate_type = "lib"]

#[cfg(test)]
mod tests;

#[repr(u8)]
#[cfg_attr(test, derive(Clone, Copy, Debug, PartialEq, Eq))]
pub enum Field {
    ChainId,
    Nonce,
    GasLimit,
    MaxFeePerGas,
    MaxPriorityFeePerGas,
    To,
    Value,
    AccessList,
    AuthorizationList,
    Input,
    Ignore,
}

// Only Parsed is observed. The opaque alternative models an indirect
// return without assigning a meaning to any bytes beyond the field.
#[repr(u8)]
pub enum FieldResult {
    Opaque([usize; 2]) = 0,
    Parsed(Field) = 9,
}

#[no_mangle]
pub fn target_fn(input: &[u8]) -> FieldResult {
    use FieldResult::Parsed;

    match input {
        b"chainId" => Parsed(Field::ChainId),
        b"nonce" => Parsed(Field::Nonce),
        b"gasLimit" | b"gas" => Parsed(Field::GasLimit),
        b"maxFeePerGas" => Parsed(Field::MaxFeePerGas),
        b"maxPriorityFeePerGas" => Parsed(Field::MaxPriorityFeePerGas),
        b"to" => Parsed(Field::To),
        b"value" => Parsed(Field::Value),
        b"accessList" => Parsed(Field::AccessList),
        b"authorizationList" => Parsed(Field::AuthorizationList),
        b"input" => Parsed(Field::Input),
        _ => Parsed(Field::Ignore),
    }
}
