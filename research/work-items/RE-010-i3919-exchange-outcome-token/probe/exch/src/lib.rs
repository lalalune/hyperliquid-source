//! MIT. Static #115 outcome token construction probe. No linked runtime.
extern crate base;
use std::collections::BTreeSet;
#[repr(u16)]
pub enum Error {
    Other = 0,
    Wide([u128; 6]) = 417,
}
#[repr(C)]
pub struct Context {
    prefix: [u8; 184],
    counter: u64,
    more: [u8; 0x290 - 192],
    seen: BTreeSet<u64>,
    tail: [u8; 0xb9a - 0x290 - 24],
    flag: u8,
}
#[repr(C)]
pub struct Params(String, u8, u8);
#[repr(C)]
pub struct Item([u8; 20], String);
type Addr = [u8; 20];
// Opaque calls preserve only the observed interfaces. The getters below
// keep all call arguments live through ThinLTO.
unsafe extern "Rust" {
    fn inner_allocate(
        c: &mut Context,
        a: &Addr,
        p: Params,
        n: u64,
        x: Option<u64>,
        y: Option<(u64, u64, bool)>,
    ) -> Result<u64, Error>;
    fn inner_set(
        c: &mut Context,
        a: &Addr,
        id: u64,
        item: &Item,
        x: u64,
        more: &[u64],
        z: u64,
    ) -> Result<(), Error>;
    fn inner_finish(c: &mut Context, f: u8, id: u64, s: &str, z: u32) -> Result<(), Error>;
}
#[unsafe(no_mangle)]
pub fn create(c: &mut Context) -> Result<u64, Error> {
    let id = unsafe {
        allocate(
            c,
            &Addr::default(),
            Params(format!("o{}", { c.counter }), 0, 5),
            100000,
            None,
            None,
        )
    }?;
    c.seen.insert(id);
    let max = u64::MAX.to_string();
    unsafe {
        set(
            c,
            &Addr::default(),
            id,
            &make_item(&id.to_be_bytes(), max.clone()),
            1,
            &[],
            0,
        )?
    };
    unsafe { finish(c, c.flag, id, &max, 1) }?;
    Ok(id)
}

#[inline(never)]
unsafe fn allocate(
    c: &mut Context,
    a: &Addr,
    p: Params,
    n: u64,
    x: Option<u64>,
    y: Option<(u64, u64, bool)>,
) -> Result<u64, Error> {
    unsafe { inner_allocate(c, a, p, n, x, y) }
}

#[inline(never)]
unsafe fn set(
    c: &mut Context,
    a: &Addr,
    id: u64,
    item: &Item,
    x: u64,
    more: &[u64],
    z: u64,
) -> Result<(), Error> {
    unsafe { inner_set(c, a, id, item, x, more, z) }
}

#[inline(never)]
unsafe fn finish(c: &mut Context, f: u8, id: u64, s: &str, z: u32) -> Result<(), Error> {
    unsafe { inner_finish(c, f, id, s, z) }
}
#[unsafe(no_mangle)]
pub fn expose_allocate() -> *const () {
    allocate as *const ()
}
#[unsafe(no_mangle)]
pub fn expose_set() -> *const () {
    set as *const ()
}
#[unsafe(no_mangle)]
pub fn expose_finish() -> *const () {
    finish as *const ()
}
fn make_item(bytes: &[u8; 8], s: String) -> Item {
    let mut a = [0u8; 20];
    a[0] = 0x32;
    a[12..].copy_from_slice(bytes);
    Item(a, s)
}
