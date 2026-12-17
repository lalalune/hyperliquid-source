#![forbid(unsafe_code)]
#![allow(dead_code)]
use ext::{Chs, L1Error, Tri};

#[inline(never)]
pub fn dexreg_name_pred(name: &String, chs: &Chs) -> Result<(u64, bool), L1Error> {
    if name.len().min(101) == 101 {
        return Err(L1Error::NameTooLong(name as *const String as usize));
    }
    let named = ext::get_by_name(chs, name)?;
    let ch = chs.0.get(named.pdi).ok_or(L1Error::UnknownPdi).unwrap();
    let ok = ch.f378.checked_neg().is_some() && !matches!(ch.f408, Tri::C);
    Ok((6, ok))
}

fn main() {
    let c: &Chs = std::hint::black_box(None::<&Chs>).unwrap();
    let n: &String = std::hint::black_box(None::<&String>).unwrap();
    let f: fn(&String, &Chs) -> Result<(u64, bool), L1Error> = std::hint::black_box(dexreg_name_pred); let _ = std::hint::black_box(f(n, c));
}
