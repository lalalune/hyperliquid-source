#![crate_type = "lib"]

#[cfg(test)]
mod tests;

#[repr(u8)]
#[cfg_attr(test, derive(Clone, Copy, Debug, PartialEq, Eq))]
pub enum Field {
    Nou,
    Nqu,
    Fs,
    L,
    Ndo,
    Mut,
    Uoa,
    Mdo,
    Mdod,
    Mnd,
    Mao,
    Mnao,
    Mnaq,
    Den,
    Tem,
    Dts,
    Utd,
    Tto,
    Otq,
    Ots,
    Qts,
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
        "nou" => Parsed(Field::Nou),
        "nqu" => Parsed(Field::Nqu),
        "fs" => Parsed(Field::Fs),
        "l" => Parsed(Field::L),
        "ndo" => Parsed(Field::Ndo),
        "mut" => Parsed(Field::Mut),
        "uoa" => Parsed(Field::Uoa),
        "mdo" => Parsed(Field::Mdo),
        "mdod" => Parsed(Field::Mdod),
        "mnd" => Parsed(Field::Mnd),
        "mao" => Parsed(Field::Mao),
        "mnao" => Parsed(Field::Mnao),
        "mnaq" => Parsed(Field::Mnaq),
        "den" => Parsed(Field::Den),
        "tem" => Parsed(Field::Tem),
        "dts" => Parsed(Field::Dts),
        "utd" => Parsed(Field::Utd),
        "tto" => Parsed(Field::Tto),
        "otq" => Parsed(Field::Otq),
        "ots" => Parsed(Field::Ots),
        "qts" => Parsed(Field::Qts),
        _ => Parsed(Field::Ignore),
    }
}
