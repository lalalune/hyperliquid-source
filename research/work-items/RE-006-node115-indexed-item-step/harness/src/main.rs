#![allow(dead_code)]
use std::hint::black_box;
use idxstep::*;
#[global_allocator]
static G: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Default)]
pub struct T([u64; 4]);

pub mod ev {
    use super::*;
    #[inline(never)]
    pub fn make(f: u8, b: u64, a: u64, z: u32) -> T {
        black_box(T([f as u64, b, a, z as u64]))
    }
    #[inline(never)]
    pub fn apply(it: &Item, user: &User, c: u32, s: &S, t: &T, ex: &Ex) -> Result<(), Err> {
        black_box((it, user, c, s, t, ex));
        black_box(Ok(()))
    }
    #[inline(never)]
    pub fn apply_b(it: &Item, user: &User, c: u32, s: &S, t: &T, ex: &Ex) -> Result<(), Err> {
        black_box((it, user, c, s, t, ex, 1));
        black_box(Ok(()))
    }
    #[inline(never)]
    pub fn apply_l(it: &Item, user: &User, c: u32, s: &S, t: &T, ex: &ExL) -> Result<(), Err> {
        black_box((it, user, c, s, t, ex));
        black_box(Ok(()))
    }
}

macro_rules! step {
    ($m:ident, $ex:ty, $prep:ident, $apply:ident) => {
        pub mod $m {
            use super::*;
            #[inline(never)]
            pub fn step(ex: &$ex, user: &User, c: u32, idx: usize, max: Option<u64>) -> Result<(), Err> {
                let t = match ex.mode {
                    Mode::On { a, b, .. } => ev::make(ex.flag_b9a, b, a, 0),
                    Mode::Off => T::default(),
                };
                let items = ex.items.as_ref().ok_or(Err::V407)?;
                let it = items.get(idx).ok_or(Err::V408)?;
                let s = $prep(ex, Key(*user), it, max)?;
                ev::$apply(it, user, c, &s, &t, ex)?;
                Ok(())
            }
        }
    };
}

step!(step_a, Ex, prep, apply);
step!(step_b, Ex, prep, apply_b);
step!(step_l, ExL, prep_l, apply_l);

fn main() {
    let u = black_box(&[1; 20]);
    if let Some(ex) = black_box(None::<&Ex>) {
        let _ = black_box(step_a::step(ex, u, black_box(3), black_box(4), black_box(Some(9))));
        let _ = black_box(step_b::step(ex, u, black_box(3), black_box(4), black_box(Some(9))));
    }
    if let Some(ex) = black_box(None::<&ExL>) {
        let _ = black_box(step_l::step(ex, u, black_box(3), black_box(4), black_box(Some(9))));
    }
}
