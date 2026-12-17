#![allow(dead_code)]
use core::ptr::NonNull;
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

pub struct ErrVt { pub object_drop: unsafe fn(NonNull<ErrImp>) }
#[repr(C)] pub struct ErrImp { pub vt: &'static ErrVt }
pub struct AErr { inner: NonNull<ErrImp> }
impl Drop for AErr { fn drop(&mut self) { unsafe { (self.inner.as_ref().vt.object_drop)(self.inner) } } }

pub struct Err16(u64, u64);
impl Drop for Err16 { #[inline(never)] fn drop(&mut self) { black_box(&self); } }

pub struct T80 { b: Box<dyn Fn()>, s: Vec<String>, t: String, x: u64, y: u64 }
pub struct V56 { b: Box<dyn Fn()>, s: String, x: [u64; 2] }
pub enum Book { Deque(std::collections::VecDeque<T80>), Map(std::collections::BTreeMap<u64, V56>) }
pub struct U24(Vec<u8>);
#[repr(align(16))] pub struct W(Option<String>);

#[repr(C)]
pub struct State { _p: [u64; 5], pub height: core::sync::atomic::AtomicU64, _q: [u8; 0x938], pub v: Vec<u64>, _r: [u8; 0xb58], pub w: Vec<u64> }

pub struct Inner { v: Option<String>, a: bool, b: bool, c: bool }

pub struct Args<'a> { pair: &'a [u64], st: &'a &'a State }
#[repr(C)] pub struct Wrap<'a, T> { h: u64, data: &'a T }

#[inline(never)] fn collect_a(a: Args<'_>) -> U24 { black_box(&a); black_box(U24(Vec::new())) }
#[inline(never)] fn convert(u: U24) -> Book { black_box(&u); black_box(Book::Deque(Default::default())) }

#[inline(never)] #[track_caller]
fn write1<T>(v: &T, path: &str) -> Result<(), AErr> { black_box((v as *const T, path, core::panic::Location::caller())); black_box(Ok(())) }
#[inline(never)] #[track_caller]
fn write2<T>(v: &T, path: &str) -> Result<(), AErr> { black_box((v as *const T, path, core::panic::Location::caller())); black_box(Ok(())) }

fn fa() {} fn fb() {}
#[inline(never)]
fn inner1(st: &State, v: W, a: bool, b: bool, h: Option<u64>, path: &str, f: fn()) { black_box((st as *const State, v, a, b, h, path, f)); }
#[inline(never)]
fn inner2(st: &State, v: W, a: bool, b: bool, h: Option<u64>, path: &str, f: fn()) { black_box(2u8); black_box((st as *const State, v, a, b, h, path, f)); }

#[inline(never)]
pub fn save_l4(opt: Option<Inner>, st: &State, path: &str, flag: bool) {
    let h = if flag { Some(st.height.load(core::sync::atomic::Ordering::Relaxed)) } else { None };
    match opt {
        Some(Inner { v, a, b, c }) => {
            let w = W(v);
            if c { inner1(st, w, a, b, h, path, fa) } else { inner2(st, w, a, b, h, path, fb) }
        }
        None => {
            let r = convert(collect_a(Args { pair: &st.v, st: &{ st } }));
            let data = &r;
            let _ = match h { Some(h) => write1(&Wrap { h, data: &data }, path), None => write2(&data, path) };
        }
    }
}

#[inline(never)]
pub fn save_l4a(opt: Option<Inner>, st: &State, path: &str, flag: bool) {
    let h = if flag { Some(st.height.load(core::sync::atomic::Ordering::Relaxed)) } else { None };
    match opt {
        Some(Inner { v, a, b, c }) => {
            let w = W(v);
            if c { inner1(st, w, a, b, h, path, fa) } else { inner2(st, w, a, b, h, path, fb) }
        }
        None => {
            let r = convert(collect_a(Args { pair: &st.v, st: &{ st } }));
            let data = &r;
            let res = match h { Some(h) => write1(&Wrap { h, data: &data }, path), None => write2(&data, path) };
            if let Err(e) = res { drop(e); }
        }
    }
}

#[inline(never)]
pub fn save_l4b(opt: Option<Inner>, st: &State, path: &str, flag: bool) {
    let h = if flag { Some(st.height.load(core::sync::atomic::Ordering::Relaxed)) } else { None };
    match opt {
        Some(Inner { v, a, b, c }) => {
            let w = W(v);
            if c { inner1(st, w, a, b, h, path, fa) } else { inner2(st, w, a, b, h, path, fb) }
        }
        None => {
            let r = convert(collect_a(Args { pair: &st.v, st: &{ st } }));
            let data = &r;
            if let Err(e) = match h { Some(h) => write1(&Wrap { h, data: &data }, path), None => write2(&data, path) } { black_box(()); drop(e) }
        }
    }
}

#[inline(never)]
pub fn save_l4m(opt: Option<Inner>, st: &State, path: &str, flag: bool) {
    let h = if flag { Some(st.height.load(core::sync::atomic::Ordering::Relaxed)) } else { None };
    match opt {
        Some(Inner { v, a, b, c }) => {
            if c { inner1(st, W(v.map(|x| x)), a, b, h, path, fa) } else { inner2(st, W(v.map(|x| x)), a, b, h, path, fb) }
        }
        None => {
            let r = convert(collect_a(Args { pair: &st.v, st: &st }));
            let data = &r;
            let _ = match h { Some(h) => write1(&Wrap { h, data: &data }, path), None => write2(&data, path) };
        }
    }
}

#[inline(never)]
pub fn save_l4c(opt: Option<Inner>, st: &State, path: &str, flag: bool) {
    let h = if flag { Some(st.height.load(core::sync::atomic::Ordering::Relaxed)) } else { None };
    match opt {
        Some(i) => {
            let i = core::convert::identity(i); if i.c { inner1(st, W(i.v), i.a, i.b, h, path, fa) } else { inner2(st, W(i.v), i.a, i.b, h, path, fb) }
        }
        None => {
            let r = convert(collect_a(Args { pair: &st.v, st: &st }));
            let data = &r;
            let _ = match h { Some(h) => write1(&Wrap { h, data: &data }, path), None => write2(&data, path) };
        }
    }
}

#[inline(never)]
pub fn save_l4x(opt: Option<InnerX>, st: &State, path: &str, flag: bool) {
    let h = if flag { Some(st.height.load(core::sync::atomic::Ordering::Relaxed)) } else { None };
    match opt {
        Some(InnerX { v, a, b, c }) => {
            if c.get() { inner1(st, W(v), a, b, h, path, fa) } else { inner2(st, W(v), a, b, h, path, fb) }
        }
        None => {
            let r = convert(collect_a(Args { pair: &st.v, st: &st }));
            let data = &r;
            let _ = match h { Some(h) => write1(&Wrap { h, data: &data }, path), None => write2(&data, path) };
        }
    }
}

pub struct InnerX { v: Option<String>, a: bool, b: bool, c: core::cell::Cell<bool> }
#[inline(never)]
pub fn save_l4r(opt: Option<Inner>, st: &State, path: &str, flag: bool) {
    let h = if flag { Some(st.height.load(core::sync::atomic::Ordering::Relaxed)) } else { None };
    match opt {
        Some(Inner { v, a, b, c }) => {
            if c { inner1(st, W(v.map(|x| x)), a, b, h, path, fa) } else { inner2(st, W(v.map(|x| x)), a, b, h, path, fb) }
        }
        None => {
            let r = convert(collect_a(Args { pair: &st.v, st: &st }));
            let data = &r;
            let _ = match h { Some(h) => write1(&Wrap { h, data: &data }, path), None => write2(&data, path) };
        }
    }
}

impl Inner { #[inline] fn run(self, st: &State, h: Option<u64>, path: &str) { if self.c { inner1(st, W(self.v), self.a, self.b, h, path, fa) } else { inner2(st, W(self.v), self.a, self.b, h, path, fb) } } }
#[inline(never)] fn use_drops() {
    let m: std::collections::BTreeMap<u64, V56> = black_box(Default::default()); drop(m);
    let m2: std::collections::BTreeMap<u64, V56> = black_box(Default::default()); black_box(&m2); drop(m2);
    let d: std::collections::VecDeque<T80> = black_box(Default::default()); drop(d);
    let d2: std::collections::VecDeque<T80> = black_box(Default::default()); black_box(&d2); drop(d2);
    let b: Book = black_box(Book::Deque(Default::default())); drop(b);
}
#[inline(never)] fn use_dq0(d: std::collections::VecDeque<T80>) { black_box(&d); }
#[inline(never)] fn use_bk0(d: Book) { black_box(&d); }
#[inline(never)] fn use_dq1(d: std::collections::VecDeque<T80>) { black_box(&d); }
#[inline(never)] fn use_bk1(d: Book) { black_box(&d); }
#[inline(never)] fn use_dq2(d: std::collections::VecDeque<T80>) { black_box(&d); }
#[inline(never)] fn use_bk2(d: Book) { black_box(&d); }
#[inline(never)] fn use_dq3(d: std::collections::VecDeque<T80>) { black_box(&d); }
#[inline(never)] fn use_bk3(d: Book) { black_box(&d); }
fn main() {
    use_drops();
    use_dq0(black_box(Default::default()));
    use_bk0(black_box(Book::Deque(Default::default())));
    use_dq1(black_box(Default::default()));
    use_bk1(black_box(Book::Deque(Default::default())));
    use_dq2(black_box(Default::default()));
    use_bk2(black_box(Book::Deque(Default::default())));
    use_dq3(black_box(Default::default()));
    use_bk3(black_box(Book::Deque(Default::default())));

    let st0: &State = black_box(unsafe { &*(8 as *const State) });
    inner1(st0, black_box(W(None)), black_box(true), black_box(false), black_box(None), black_box(String::new().as_str()), black_box(fb as fn()));
    inner2(st0, black_box(W(None)), black_box(true), black_box(false), black_box(None), black_box(String::new().as_str()), black_box(fa as fn()));
    let st: &State = black_box(unsafe { &*(8 as *const State) });
    save_l4(black_box(None), st, black_box(String::new().as_str()), black_box(true));
    save_l4a(black_box(None), st, black_box(String::new().as_str()), black_box(true));
    save_l4b(black_box(None), st, black_box(String::new().as_str()), black_box(true));
    save_l4m(black_box(None), st, black_box(String::new().as_str()), black_box(true));
    save_l4x(black_box(None), st, black_box(String::new().as_str()), black_box(true));
    save_l4r(black_box(None), st, black_box(String::new().as_str()), black_box(true));
    save_l4c(black_box(None), st, black_box(String::new().as_str()), black_box(true));
}
