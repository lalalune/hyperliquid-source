// MIT. Independently authored from #115 instructions; C++ allocation/ABI not reproduced.
#[path="hash_index.rs"] pub mod hash_index;
use hash_index::HashIndexBuilder;
pub struct State {
    pub interval: i32, pub counter: i32, pub share: u8, pub delta: u8,
    pub bytes: Vec<u8>, pub restarts: Vec<u32>, pub estimate: u64,
    pub annex_enabled: u8, pub increment: f64, pub annex: HashIndexBuilder,
    // The native member is deliberately not used by AddWithLastKey.
    pub stored_last_key: Vec<u8>, pub finished: u8,
}
#[derive(Debug, PartialEq)] pub enum Error { ShortInternalKey, Length }
fn varint(mut n: u32, out: &mut Vec<u8>) {
    while n >= 128 { out.push(n as u8 | 128); n >>= 7; }
    out.push(n as u8);
}
pub fn append_fits(current: u64, additional: u64) -> bool {
    0x3fff_ffff_ffff_ffffu64.wrapping_sub(current) >= additional
}
fn append(out: &mut Vec<u8>, part: &[u8]) -> Result<(), Error> {
    if !append_fits(out.len() as u64, part.len() as u64) { return Err(Error::Length); }
    out.extend_from_slice(part); Ok(())
}
/// Full normal-return body, with authored rejection of an unsafe short annex key.
/// Allocation failure/unwind and the C++ object ABI are outside this candidate.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn add_with_last_key(s: &mut State, key: &[u8], absolute: &[u8], previous: &[u8], delta: &[u8]) -> Result<(), Error> {
    let annex_active = s.annex_enabled != 0 && s.increment > 0.0;
    if annex_active && key.len() < 8 { return Err(Error::ShortInternalKey); }
    let before = s.bytes.len();
    let shared = if s.counter >= s.interval {
        s.restarts.push(before as u32);
        s.estimate = s.estimate.wrapping_add(4);
        s.counter = 0;
        0
    } else if s.share != 0 {
        let limit = previous.len().min(key.len()).min(before);
        (0..limit).take_while(|&i| previous[i] == key[i]).count()
    } else { 0 };
    let mut header = Vec::with_capacity(15);
    varint(shared as u32, &mut header);
    varint((key.len() - shared) as u32, &mut header);
    if s.delta == 0 { varint(absolute.len() as u32, &mut header); }
    append(&mut s.bytes, &header)?;
    append(&mut s.bytes, &key[shared..])?;
    append(&mut s.bytes, if shared != 0 && s.delta != 0 { delta } else { absolute })?;
    if annex_active {
        s.annex.add(&key[..key.len()-8], (s.restarts.len() as u64).wrapping_sub(1));
        if !s.annex.enabled() { s.annex_enabled = 0; }
    }
    s.estimate = s.estimate.wrapping_add((s.bytes.len() - before) as u64);
    s.counter = s.counter.wrapping_add(1);
    Ok(())
}
