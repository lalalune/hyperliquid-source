#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Word = [u64; 4];
type Addr = [u8; 20];
// Only a shared reference crosses the boundary. No context fields inferred.
#[cfg(not(test))]
#[allow(dead_code)]
pub struct Context(u64);
#[cfg(test)]
pub struct Context(Option<Addr>, std::cell::Cell<usize>);
#[derive(Copy, Clone)]
pub enum Mode {
    A,
    B,
    C,
    D,
}
#[allow(dead_code)]
struct Env<'a>(&'a Addr, &'a Context, &'a Addr, &'a Mode);
// Compile-only ABI adapters for 0x547e630 and 0x5ace330. No captured code linked.
#[cfg(not(test))]
unsafe extern "Rust" {
    fn get_impl(c: &Context, a: &Addr) -> Option<Addr>;
    fn map_impl(e: &Env, a: Addr) -> Option<Word>;
}
#[cfg(not(test))]
#[inline(never)]
fn get(c: &Context, a: &Addr) -> Option<Addr> {
    unsafe { get_impl(c, a) }
}
#[cfg(not(test))]
#[inline(never)]
fn project(e: &Env, a: Addr) -> Option<Word> {
    unsafe { map_impl(e, a) }
}
const A: Addr = [
    11, 128, 101, 154, 64, 118, 233, 233, 60, 125, 190, 15, 16, 103, 90, 22, 163, 229, 194, 6,
];
const B: Addr = [
    107, 158, 119, 49, 40, 244, 83, 245, 194, 198, 9, 53, 238, 45, 226, 203, 197, 57, 10, 36,
];
const C: Addr = [
    43, 51, 112, 238, 80, 27, 74, 85, 155, 87, 212, 73, 86, 147, 84, 25, 100, 87, 216, 171,
];
const D: Addr = [
    184, 131, 57, 203, 113, 153, 183, 126, 35, 219, 110, 137, 3, 83, 226, 38, 50, 186, 99, 15,
];
fn check<const N: usize>(c: &Context, m: Mode, a: Addr, x: [Addr; N]) -> Option<[Word; N]> {
    let allowed = match m {
        Mode::A | Mode::B => a,
        Mode::C => A,
        Mode::D => B,
    };
    if a != allowed {
        return None;
    }
    let v = get(c, &a)?;
    let allowed = match m {
        Mode::A | Mode::B => v,
        Mode::C => C,
        Mode::D => D,
    };
    if v != allowed {
        return None;
    }
    let env = Env(&v, c, &a, &m);
    let mapped = x.map(move |q| project(&env, q));
    mapped
        .into_iter()
        .collect::<Option<Vec<_>>>()?
        .try_into()
        .ok()
}
#[inline(never)]
fn one(c: &Context, m: Mode, a: Addr, x: [Addr; 1]) -> Option<[Word; 1]> {
    check(c, m, a, x)
}
#[inline(never)]
fn two(c: &Context, m: Mode, a: Addr, x: [Addr; 2]) -> Option<[Word; 2]> {
    check(c, m, a, x)
}

#[unsafe(no_mangle)]
pub fn first(c: &Context, m: Mode, a: Addr, x: [Addr; 1]) -> Option<[Word; 1]> {
    one(c, m, a, x)
}
#[unsafe(no_mangle)]
pub fn second(c: &Context, m: Mode, a: Addr, x: [Addr; 2]) -> Option<[Word; 2]> {
    two(c, m, a, x)
}

#[cfg(test)]
fn get(c: &Context, _: &Addr) -> Option<Addr> {
    c.0
}
#[cfg(test)]
fn project(e: &Env, a: Addr) -> Option<Word> {
    e.1.1.set(e.1.1.get() + 1);
    (a[0] != 0).then_some([a[0] as u64; 4])
}
#[test]
fn gates_and_eager_map() {
    let ctx = Context(Some(C), 0.into());
    assert_eq!(one(&ctx, Mode::C, B, [A]), None);
    assert_eq!(one(&ctx, Mode::D, B, [A]), None);
    assert_eq!(one(&Context(None, 0.into()), Mode::A, B, [A]), None);
    assert_eq!(ctx.1.get(), 0);
    assert_eq!(one(&ctx, Mode::C, A, [B]), Some([[107; 4]]));
    assert_eq!(two(&ctx, Mode::A, B, [B, A]), Some([[107; 4], [11; 4]]));
    assert_eq!(two(&ctx, Mode::B, B, [[0; 20], A]), None);
    assert_eq!(ctx.1.get(), 5);
    assert_eq!(
        two(&Context(Some(D), 0.into()), Mode::D, B, [A, B]),
        Some([[11; 4], [107; 4]])
    );
}
