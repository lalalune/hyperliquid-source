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
pub fn target_fn(input: &[u8]) -> FieldResult {
    use FieldResult::Parsed;

    match input {
        b"dp" => Parsed(Field::Dp),
        b"du" => Parsed(Field::Du),
        b"o" => Parsed(Field::O),
        b"os" => Parsed(Field::Os),
        b"pmmt" => Parsed(Field::Pmmt),
        b"pmmu" => Parsed(Field::Pmmu),
        b"e" => Parsed(Field::Enabled),
        b"enabled" => Parsed(Field::Enabled),
        b"pmv" => Parsed(Field::Pmv),
        b"pma" => Parsed(Field::Pma),
        b"r" => Parsed(Field::Reserves),
        b"reserves" => Parsed(Field::Reserves),
        b"p" => Parsed(Field::UsdtUsdcPx),
        b"usdt_usdc_px" => Parsed(Field::UsdtUsdcPx),
        b"n" => Parsed(Field::Enp),
        b"enp" => Parsed(Field::Enp),
        b"b" => Parsed(Field::Bl),
        b"bl" => Parsed(Field::Bl),
        b"bog" => Parsed(Field::Bog),
        b"pmdl" => Parsed(Field::Pmdl),
        b"pml" => Parsed(Field::Pml),
        b"uobc" => Parsed(Field::Uobc),
        b"ubgl" => Parsed(Field::Ubgl),
        b"ubul" => Parsed(Field::Ubul),
        b"bwo" => Parsed(Field::Bwo),
        b"mbs" => Parsed(Field::Mbs),
        b"u" => Parsed(Field::UserToState),
        b"user_to_state" => Parsed(Field::UserToState),
        _ => Parsed(Field::Ignore),
    }
}
