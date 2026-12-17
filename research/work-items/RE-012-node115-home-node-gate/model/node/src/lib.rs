macro_rules! x10 {
    ($($t:tt)*) => { $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* };
}

pub mod node;

use l1::Address;
use node::State;

#[inline(never)]
pub fn validator_0(state: &State) -> usize {
    let mut n = 0;
    for v in state.validators.iter() {
        if v.0[0] == 0 { n += 1; }
    }
    n
}

#[inline(never)]
pub fn validator_1(state: &State) -> usize {
    let mut n = 0;
    for v in state.validators.iter() {
        if v.0[1] == 1 { n += 1; }
    }
    n
}

#[inline(never)]
pub fn validator_2(state: &State) -> usize {
    let mut n = 0;
    for v in state.validators.iter() {
        if v.0[2] == 2 { n += 1; }
    }
    n
}

#[inline(never)]
pub fn validator_3(state: &State) -> usize {
    let mut n = 0;
    for v in state.validators.iter() {
        if v.0[3] == 3 { n += 1; }
    }
    n
}

#[inline(never)]
pub fn validator_4(state: &State) -> usize {
    let mut n = 0;
    for v in state.validators.iter() {
        if v.0[4] == 4 { n += 1; }
    }
    n
}

#[inline(never)]
pub fn validator_5(state: &State) -> usize {
    let mut n = 0;
    for v in state.validators.iter() {
        if v.0[5] == 5 { n += 1; }
    }
    n
}

#[inline(never)]
pub fn validator_6(state: &State) -> usize {
    let mut n = 0;
    for v in state.validators.iter() {
        if v.0[6] == 6 { n += 1; }
    }
    n
}

#[inline(never)]
pub fn validator_7(state: &State) -> usize {
    let mut n = 0;
    for v in state.validators.iter() {
        if v.0[7] == 7 { n += 1; }
    }
    n
}

pub fn first_validator(state: &State) -> Option<Address> {
    state.validators.iter().next().copied()
}


#[inline(never)]
pub fn root_filler(mut x: u64) -> u64 {
    x10! { x10! { x10! { x = std::hint::black_box(x.wrapping_mul(0x51_7cc1_b727_220a).rotate_left(7)); } } }
    x
}
