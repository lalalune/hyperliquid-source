use std::hint::black_box;

#[inline(never)]
pub fn company_iter(m: &std::collections::BTreeMap<String, u8>) -> usize {
    let mut n = 0;
    for (k, _) in black_box(m).iter() { n += k.len(); }
    n
}

#[inline(never)]
pub fn company_iter2(m: &std::collections::BTreeMap<String, u8>) -> u64 {
    let mut n = 0;
    for (_, v) in black_box(m).iter() { n ^= u64::from(*v); }
    n
}

#[inline(never)]
pub fn company_iter3(m: &std::collections::BTreeMap<String, u8>) -> u64 {
    let mut n = 0;
    for (_, v) in black_box(m).iter() { n ^= u64::from(*v); }
    n
}

#[inline(never)]
pub fn company_iter4(m: &std::collections::BTreeMap<String, u8>) -> u64 {
    let mut n = 0;
    for (_, v) in black_box(m).iter() { n ^= u64::from(*v); }
    n
}
