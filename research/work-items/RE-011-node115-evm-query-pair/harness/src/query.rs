//! Balance queries behind two address checks. The control flow, the constants and the captures come from the node; names are descriptive.
use std::hint::black_box;

pub type Word = [u64; 4];
pub type Addr = [u8; 20];
pub struct Context(pub u64);

#[derive(Copy, Clone)]
pub enum Mode { A, B, C, D }

const OWNER_C: Addr = [11, 128, 101, 154, 64, 118, 233, 233, 60, 125, 190, 15, 16, 103, 90, 22, 163, 229, 194, 6];
const OWNER_D: Addr = [107, 158, 119, 49, 40, 244, 83, 245, 194, 198, 9, 53, 238, 45, 226, 203, 197, 57, 10, 36];
const TARGET_C: Addr = [43, 51, 112, 238, 80, 27, 74, 85, 155, 87, 212, 73, 86, 147, 84, 25, 100, 87, 216, 171];
const TARGET_D: Addr = [184, 131, 57, 203, 113, 153, 183, 126, 35, 219, 110, 137, 3, 83, 226, 38, 50, 186, 99, 15];

/// What the projection borrows: the returned address, the context, the first address and the mode.
struct Env<'a>(&'a Addr, &'a Context, &'a Addr, &'a Mode);

/// Stand-in for the read of the target address.
#[inline(never)]
fn target(context: &Context, owner: &Addr) -> Option<Addr> {
    if black_box(context).0 == 7 { return None; }
    Some(black_box(*owner))
}
/// Stand-in for the balance read; it reads its arguments only.
#[inline(never)]
fn balance(env: &Env, item: Addr) -> Option<Word> {
    let n = black_box(u64::from(item[3]) + u64::from(env.0[1]) + env.1.0 + u64::from(env.2[2]) + *env.3 as u64);
    if n == 9 { return None; }
    Some([n, black_box(1), black_box(2), black_box(3)])
}

/// The query for one item is this generic function itself; the query for two items is a function of its own that inlined it.
pub fn gated<const N: usize>(context: &Context, mode: Mode, owner: Addr, items: [Addr; N]) -> Option<[Word; N]> {
    let allowed = match mode { Mode::A | Mode::B => owner, Mode::C => OWNER_C, Mode::D => OWNER_D };
    if owner != allowed { return None; }
    let found = target(context, &owner)?;
    let allowed = match mode { Mode::A | Mode::B => found, Mode::C => TARGET_C, Mode::D => TARGET_D };
    if found != allowed { return None; }
    let env = Env(&found, context, &owner, &mode);
    let rows = items.map(move |item| balance(&env, item));
    rows.into_iter().collect::<Option<Vec<_>>>()?.try_into().ok()
}

#[inline(never)]
pub fn gated_two(context: &Context, mode: Mode, owner: Addr, items: [Addr; 2]) -> Option<[Word; 2]> { gated(context, mode, owner, items) }
