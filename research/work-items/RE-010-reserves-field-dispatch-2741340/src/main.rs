#![crate_type = "lib"]

#[cfg(test)]
mod tests;

#[repr(u8)]
#[cfg_attr(test, derive(Clone, Copy, Debug, PartialEq, Eq))]
pub enum Field {
    Dp,
    Du,
    O,
    Os,
    Pmmt,
    Pmmu,
    Enabled,
    Pmv,
    Pma,
    Reserves,
    UsdtUsdcPx,
    Enp,
    Bl,
    Bog,
    Pmdl,
    Pml,
    Uobc,
    Ubgl,
    Ubul,
    Bwo,
    Mbs,
    UserToState,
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
pub fn target_fn(input: &str) -> FieldResult {
    use FieldResult::Parsed;

    match input {
        "dp" => Parsed(Field::Dp),
        "du" => Parsed(Field::Du),
        "o" => Parsed(Field::O),
        "os" => Parsed(Field::Os),
        "pmmt" => Parsed(Field::Pmmt),
        "pmmu" => Parsed(Field::Pmmu),
        "enabled" | "e" => Parsed(Field::Enabled),
        "pmv" => Parsed(Field::Pmv),
        "pma" => Parsed(Field::Pma),
        "reserves" | "r" => Parsed(Field::Reserves),
        "usdt_usdc_px" | "p" => Parsed(Field::UsdtUsdcPx),
        "enp" | "n" => Parsed(Field::Enp),
        "bl" | "b" => Parsed(Field::Bl),
        "bog" => Parsed(Field::Bog),
        "pmdl" => Parsed(Field::Pmdl),
        "pml" => Parsed(Field::Pml),
        "uobc" => Parsed(Field::Uobc),
        "ubgl" => Parsed(Field::Ubgl),
        "ubul" => Parsed(Field::Ubul),
        "bwo" => Parsed(Field::Bwo),
        "mbs" => Parsed(Field::Mbs),
        "user_to_state" | "u" => Parsed(Field::UserToState),
        _ => Parsed(Field::Ignore),
    }
}
