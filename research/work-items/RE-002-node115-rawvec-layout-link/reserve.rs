#![forbid(unsafe_code)]
use std::collections::VecDeque;

#[repr(C, align(1))]
struct Block1<const N: usize>([u8; N]);
impl<const N: usize> Default for Block1<N> {
    fn default() -> Self {
        Self([0; N])
    }
}

#[repr(C, align(4))]
struct Block4<const N: usize>([u8; N]);
impl<const N: usize> Default for Block4<N> {
    fn default() -> Self {
        Self([0; N])
    }
}

#[repr(C, align(8))]
struct Block8<const N: usize>([u8; N]);
impl<const N: usize> Default for Block8<N> {
    fn default() -> Self {
        Self([0; N])
    }
}

#[repr(C, align(16))]
struct Block16<const N: usize>([u8; N]);
impl<const N: usize> Default for Block16<N> {
    fn default() -> Self {
        Self([0; N])
    }
}

#[repr(C, align(128))]
struct Block128<const N: usize>([u8; N]);
impl<const N: usize> Default for Block128<N> {
    fn default() -> Self {
        Self([0; N])
    }
}

#[inline(never)]
fn run<T: Default>(n: usize) {
    let mut d = VecDeque::new();
    for _ in 0..n {
        d.push_back(T::default());
        d.push_front(T::default());
    }
    d.reserve(n);

    core::hint::black_box(d);
}

pub fn run_all(n: usize) {
    run::<u8>(n);
    run::<Block1<4>>(n);
    run::<Block1<24>>(n);
    run::<Block1<34>>(n);
    run::<Block1<40>>(n);
    run::<Block1<288>>(n);
    run::<Block4<8>>(n);
    run::<Block4<12>>(n);
    run::<Block4<16>>(n);
    run::<Block4<20>>(n);
    run::<Block4<48>>(n);
    run::<Block8<8>>(n);
    run::<Block8<16>>(n);
    run::<Block8<24>>(n);
    run::<Block8<32>>(n);
    run::<Block8<64>>(n);
    run::<Block8<80>>(n);
    run::<Block8<88>>(n);
    run::<Block8<104>>(n);
    run::<Block8<136>>(n);
    run::<Block8<160>>(n);
    run::<Block8<176>>(n);
    run::<Block8<184>>(n);
    run::<Block8<200>>(n);
    run::<Block8<208>>(n);
    run::<Block8<216>>(n);
    run::<Block8<224>>(n);
    run::<Block8<256>>(n);
    run::<Block8<264>>(n);
    run::<Block8<272>>(n);
    run::<Block8<288>>(n);
    run::<Block8<320>>(n);
    run::<Block8<488>>(n);
    run::<Block8<528>>(n);
    run::<Block8<592>>(n);
    run::<Block8<712>>(n);
    run::<Block16<16>>(n);
    run::<Block16<64>>(n);
    run::<Block16<112>>(n);
    run::<Block16<288>>(n);
    run::<Block16<560>>(n);
    run::<Block128<128>>(n);
}
