//! Timed cvalidator delegation. Only delegate is compared.
//! The optional state value models the observed discriminant at +0x80.
#![allow(dead_code)]
use ext::*;
impl Drop for LocalError {
    #[inline(never)]
    fn drop(&mut self) {
        std::hint::black_box(self);
    }
}
#[repr(transparent)]
struct LocalError(Error);
#[repr(C)]
struct State {
    prefix: [u8; 0x60],
    now: Time,
    skip: [u8; 0x14],
    status: Option<u64>,
    skip2: [u8; 0xb9a - 0x90],
    mode: u8,
    skip3: [u8; 0xd88 - 0xb9b],
    book: u64,
}
#[inline(never)]
fn delegate(s: &mut State, from: &User, to: &User, amount: u64) -> Result<(), LocalError> {
    s.status.ok_or(LocalError(Error::Disabled))?;
    let book = &mut s.book;
    submit(
        book,
        &Request {
            mode: s.mode,
            time: s.now,
            from: *from,
            to: *to,
            amount,
            kind: Kind(2, 0),
        },
    )
    .map_err(LocalError)?;
    Ok(())
}
fn main() {
    let mut s = State {
        prefix: [0; 0x60],
        now: Time([0; 12]),
        skip: [0; 0x14],
        status: None,
        skip2: [0; 0xb9a - 0x90],
        mode: 0,
        skip3: [0; 0xd88 - 0xb9b],
        book: 0,
    };
    let a = User([0; 20]);
    let _ = std::hint::black_box(delegate(
        std::hint::black_box(&mut s),
        std::hint::black_box(&a),
        std::hint::black_box(&a),
        std::hint::black_box(1),
    ));
}
