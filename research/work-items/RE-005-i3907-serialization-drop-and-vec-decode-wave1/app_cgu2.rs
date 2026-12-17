#![forbid(unsafe_code)]

use bincode_fork::EncodeError;
use std::hint::black_box;
use types_crate::target_ref_fn;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
pub struct Big352(pub [u64; 44]);

impl Drop for Big352 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(self).0[0] == 0xdead_1111 {
            panic!("u1");
        }
    }
}

#[repr(C)]
pub struct Tail24(pub [u64; 3]);

impl Drop for Tail24 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(self).0[0] == 0xdead_2222 {
            panic!("u2");
        }
    }
}

#[repr(C)]
pub struct Drop95 {
    pub pad: [u64; 2],
    pub v: Vec<[u64; 4]>,
    pub a: Big352,
    pub b: Tail24,
}

pub struct Enc(pub usize);

pub enum NicheA {
    Other([u64; 3]),
    SomeVec(Vec<u8>, u64),
}

pub enum NicheB {
    Other([u64; 3]),
    SomeVec(Vec<u8>, u64),
}

#[repr(C)]
pub struct TwoNiches {
    pub a: NicheA,
    pub b: NicheB,
}

#[inline(never)]
fn enc_head(x: &TwoNiches, enc: &mut Enc) -> Result<(), EncodeError> {
    if black_box((x, &mut *enc)).1.0 == 1 {
        return Err(EncodeError::UnexpectedEnd);
    }
    Ok(())
}

#[inline(never)]
fn enc_other(o: &[u64; 3], enc: &mut Enc) -> Result<(), EncodeError> {
    if black_box((o, &mut *enc)).0[0] == 1 {
        return Err(EncodeError::UnexpectedEnd);
    }
    enc.0 += 1;
    Ok(())
}

#[inline(never)]
fn enc_va(a: &NicheA, enc: &mut Enc) -> Result<(), EncodeError> {
    if black_box((a, &mut *enc)).1.0 == 2 {
        return Err(EncodeError::UnexpectedEnd);
    }
    enc.0 += 1;
    Ok(())
}

#[inline(never)]
fn enc_vb(b: &NicheB, enc: &mut Enc) -> Result<(), EncodeError> {
    if black_box((b, &mut *enc)).1.0 == 3 {
        return Err(EncodeError::UnexpectedEnd);
    }
    enc.0 += 1;
    Ok(())
}

#[inline(always)]
fn enc_a(a: &NicheA, enc: &mut Enc) -> Result<(), EncodeError> {
    match a {
        NicheA::Other(o) => enc_other(o, enc),
        NicheA::SomeVec(..) => enc_va(a, enc),
    }
}

#[inline(always)]
fn enc_b(b: &NicheB, enc: &mut Enc) -> Result<(), EncodeError> {
    match b {
        NicheB::Other(o) => enc_other(o, enc),
        NicheB::SomeVec(..) => enc_vb(b, enc),
    }
}

#[inline(never)]
pub fn encode_two_niches(x: &TwoNiches, enc: &mut Enc) -> Result<(), EncodeError> {
    enc_head(x, enc)?;
    enc_a(&x.a, enc)?;
    enc_b(&x.b, enc)?;
    Ok(())
}

#[inline(never)]
pub fn fwd9(x: &&u64) -> u64 {
    target_ref_fn(*x)
}

fn main() {
    black_box(encode_two_niches as fn(&TwoNiches, &mut Enc) -> Result<(), EncodeError>);
    black_box(fwd9 as fn(&&u64) -> u64);

    let d1: Box<dyn std::any::Any> = Box::new((Box::<[u8]>::default(), Box::<[u8]>::default()));
    let d2: Box<dyn std::any::Any> = Box::new((Vec::<[u64; 9]>::new(), Vec::<[u64; 9]>::new()));
    let d3: Box<dyn std::any::Any> = Box::new(Drop95 {
        pad: [0; 2],
        v: Vec::new(),
        a: Big352([0; 44]),
        b: Tail24([0; 3]),
    });
    black_box((d1, d2, d3));
}
