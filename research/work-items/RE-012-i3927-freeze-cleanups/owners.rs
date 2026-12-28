// SPDX-License-Identifier: MIT
// RE-012 #3927. Owned fields of the node #115 freeze writer.
// Structural stand-ins from the linked RE-009 probes. See README for provenance.
#[repr(u16, align(16))]
pub enum Check {
    Message {
        inline_key: [u8; 20],
        descriptor: [u8; 20],
        digest: [u8; 32],
        detail: Vec<u8>,
    } = 0,
    Nested {
        detail: Vec<Check>,
    } = 0x1a1,
}
type Input = Option<Check>;
const _: () = assert!(size_of::<Input>() == 112);
type Signed = Vec<Input>;

// The two opaque sides retain distinct types so the compiler can emit
// separate destructor symbols. Both drop calls bind to the same node entry.
/// Opaque 240-byte head shared by two receipt widths.
pub struct Act(pub [u64; 30]);
#[repr(C)]
pub struct Fin(pub Reply, pub [u64; 7]);
#[repr(C)]
pub struct Hist(pub Vec<Executed>, pub Vec<At8<1>>, pub Vec<At8<2>>);
#[repr(C)]
pub struct Executed(pub Act, pub Reply);
#[repr(C)]
pub struct At8<const I: usize>(pub u64, pub Opaque<I>);
pub struct Opaque<const I: usize>(pub [u64; 12]);
#[repr(C)]
pub struct Ev(pub [u8; 32], pub Vec<Reply>);
pub enum Detail {
    A([u8; 40]),
    B,
    C,
    D,
    E(String),
}
pub enum Row {
    A(Vec<Detail>),
    B(Vec<Option<String>>),
    C([u8; 56]),
    D(Vec<u64>),
    E(Option<String>),
    F(Option<String>),
    G,
    H,
    I,
    J,
    K,
    L,
    M(Vec<String>),
    N,
    O,
}
pub type Reply = Result<Row, String>;
impl Drop for Act {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&mut self.0);
    }
}
impl<const I: usize> Drop for Opaque<I> {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&mut self.0[I]);
    }
}
/// Request moved into the operation.
#[repr(C)]
pub struct Req {
    pub v: Vec<Signed>,
    pub t: u64,
}
#[repr(C)]
pub struct Item {
    pub a: Act,
    pub b: Fin,
}
#[repr(C)]
pub struct Saved {
    pub bytes: Vec<u8>,
    pub file: String,
    pub meta: u64,
    pub height: u64,
    pub linked: [u8; 32],
    pub raw: [u8; 32],
}
/// Full 256-byte return of the ABCI adapter.
#[repr(C)]
pub struct Applied {
    pub items: Vec<Item>,
    pub events: Vec<Ev>,
    pub hist: Hist,
    pub extra: Option<Saved>,
    pub freeze_changed: bool,
}

const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<Req>() == 32);
    assert!(size_of::<Signed>() == 24);
    assert!(size_of::<Item>() == 360 && offset_of!(Item, b) == 240);
    assert!(size_of::<Ev>() == 56 && offset_of!(Ev, 1) == 32);
    assert!(size_of::<Reply>() == 64);
    assert!(size_of::<Executed>() == 304 && offset_of!(Executed, 1) == 240);
    assert!(size_of::<At8<1>>() == 104 && offset_of!(At8<1>, 1) == 8);
    assert!(size_of::<At8<2>>() == 104 && offset_of!(At8<2>, 1) == 8);
    assert!(size_of::<Option<Saved>>() == 128);
    assert!(size_of::<Applied>() == 256);
    assert!(offset_of!(Applied, events) == 24);
    assert!(offset_of!(Applied, hist) == 48);
    assert!(offset_of!(Applied, extra) == 120);
    assert!(offset_of!(Applied, freeze_changed) == 248);
    assert!(size_of::<Outcome>() == 80);
};
