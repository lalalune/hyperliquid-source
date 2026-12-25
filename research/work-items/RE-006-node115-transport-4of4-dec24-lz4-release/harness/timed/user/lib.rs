//! timed/user/src/lib.rs of RE-012-node115-tcp-write-polls without its allocator, which the body driver sets.
use std::{future::Future, hint::black_box, net::SocketAddr};
use wire::{Client, Stream};
type Roots = (*const (), *const ());
fn roots<F: Future>(_: &F) -> Roots { (F::poll as *const (), std::ptr::drop_in_place::<F> as *const ()) }
fn write(client: &mut Client, bytes: &[u8], seconds: f64) -> Roots { roots(&client.write(bytes, seconds)) }
fn conn(client: &mut Client, seconds: f64) -> Roots { roots(&client.connect(seconds)) }
#[inline(never)]
pub fn keep() { company::keep(); bulk0::keep(); vecs::keep(); black_box([raw as *const ()]); let _ = black_box(Client::new as fn(SocketAddr, String) -> Client); let _ = black_box(Stream::new as *const ()); }
/// Other users of the shared generic helpers, so that their layout and template
/// arguments stay arguments as in the node's much larger units.
fn raw(s: &mut Stream, p: &[u8], w: wire::ChunkTimeout) -> Roots { roots(&s.write_timed(p, w)) }
mod company {
    use anyhow::{Error, anyhow};
    #[derive(Clone)] pub struct Z<const N: usize>([u64; N]);
    #[inline(never)] pub fn grow<const N: usize>(n: usize, a: &[Z<N>]) -> Vec<Z<N>> { let mut v = Vec::with_capacity(n); v.extend_from_slice(a); v.push(a[1].clone()); v.extend_from_slice(a); v }
    #[inline(never)] pub fn fill(n: usize, a: u32) -> (Vec<u32>, Vec<u16>, Vec<u8>) { (vec![a; n], vec![0; n], vec![a as u8; n]) }
    #[inline(never)] pub fn cow(n: usize, a: &[u8]) -> usize { use std::borrow::Cow; let c: Cow<'_, [u8]> = if n > 3 { Cow::Owned(a.to_vec()) } else { Cow::Borrowed(a) }; std::hint::black_box(&c); c.len() }
    #[inline(never)] pub fn cows(c: std::borrow::Cow<'_, [u8]>) -> usize { std::hint::black_box(&c); c.len() }
    #[inline(never)] pub fn vecs(c: Vec<std::borrow::Cow<'_, [u8]>>) -> usize { std::hint::black_box(&c); c.len() }
    #[inline(never)] pub fn one(a: &str) -> Error { anyhow!("first {a}") }
    #[inline(never)] pub fn two(a: &str, b: u32) -> Error { anyhow!("second {a} {b}") }
    #[inline(never)] pub fn keep() { std::hint::black_box([grow::<1> as *const (), cow as *const (), cows as *const (), vecs as *const (), grow::<2> as *const (), grow::<3> as *const (), fill as *const (), one as *const (), two as *const ()]); }
}

mod vecs {
    #[inline(never)] pub fn f<const N: usize>(n: usize, a: &[[u32; N]], y: [u32; N]) -> (Vec<[u32; N]>, Vec<[u32; N]>) { let mut v = vec![y; n]; v.extend_from_slice(a); v.insert(n / 2, a[0]); v.swap_remove(n / 3); v.resize(n * 2, y); let w = v.split_off(n); v.truncate(n); (v, w) }
    #[inline(never)] pub fn keep() { std::hint::black_box([f::<1> as *const (), f::<2> as *const (), f::<3> as *const (), f::<4> as *const (), f::<5> as *const (), f::<6> as *const (), f::<7> as *const (), f::<8> as *const (), f::<9> as *const (), f::<10> as *const (), f::<11> as *const (), f::<12> as *const (), f::<13> as *const (), f::<14> as *const (), f::<15> as *const (), f::<16> as *const (), f::<17> as *const (), f::<18> as *const (), f::<19> as *const (), f::<20> as *const (), f::<21> as *const (), f::<22> as *const (), f::<23> as *const (), f::<24> as *const (), f::<25> as *const (), f::<26> as *const (), f::<27> as *const (), f::<28> as *const (), f::<29> as *const (), f::<30> as *const (), f::<31> as *const (), f::<32> as *const (), f::<33> as *const (), f::<34> as *const (), f::<35> as *const (), f::<36> as *const (), f::<37> as *const (), f::<38> as *const (), f::<39> as *const (), f::<40> as *const (), f::<41> as *const (), f::<42> as *const (), f::<43> as *const (), f::<44> as *const (), f::<45> as *const (), f::<46> as *const (), f::<47> as *const (), f::<48> as *const (), f::<49> as *const (), f::<50> as *const (), f::<51> as *const (), f::<52> as *const (), f::<53> as *const (), f::<54> as *const (), f::<55> as *const (), f::<56> as *const (), f::<57> as *const (), f::<58> as *const (), f::<59> as *const (), f::<60> as *const ()]); }
}

mod bulk0 {
    #[inline(never)] pub fn f<const N: usize>(a: &mut [u64; 64]) -> u64 { let mut s = 0u64; a[0] = a[3].wrapping_mul(a[1] ^ N as u64); s ^= a[0]; a[1] = a[10].wrapping_mul(a[6] ^ N as u64); s ^= a[1]; a[2] = a[17].wrapping_mul(a[11] ^ N as u64); s ^= a[2]; a[3] = a[24].wrapping_mul(a[16] ^ N as u64); s ^= a[3]; a[4] = a[31].wrapping_mul(a[21] ^ N as u64); s ^= a[4]; a[5] = a[38].wrapping_mul(a[26] ^ N as u64); s ^= a[5]; a[6] = a[45].wrapping_mul(a[31] ^ N as u64); s ^= a[6]; a[7] = a[52].wrapping_mul(a[36] ^ N as u64); s ^= a[7]; a[8] = a[59].wrapping_mul(a[41] ^ N as u64); s ^= a[8]; a[9] = a[2].wrapping_mul(a[46] ^ N as u64); s ^= a[9]; a[10] = a[9].wrapping_mul(a[51] ^ N as u64); s ^= a[10]; a[11] = a[16].wrapping_mul(a[56] ^ N as u64); s ^= a[11]; a[12] = a[23].wrapping_mul(a[61] ^ N as u64); s ^= a[12]; a[13] = a[30].wrapping_mul(a[2] ^ N as u64); s ^= a[13]; a[14] = a[37].wrapping_mul(a[7] ^ N as u64); s ^= a[14]; a[15] = a[44].wrapping_mul(a[12] ^ N as u64); s ^= a[15]; a[16] = a[51].wrapping_mul(a[17] ^ N as u64); s ^= a[16]; a[17] = a[58].wrapping_mul(a[22] ^ N as u64); s ^= a[17]; a[18] = a[1].wrapping_mul(a[27] ^ N as u64); s ^= a[18]; a[19] = a[8].wrapping_mul(a[32] ^ N as u64); s ^= a[19]; a[20] = a[15].wrapping_mul(a[37] ^ N as u64); s ^= a[20]; a[21] = a[22].wrapping_mul(a[42] ^ N as u64); s ^= a[21]; a[22] = a[29].wrapping_mul(a[47] ^ N as u64); s ^= a[22]; a[23] = a[36].wrapping_mul(a[52] ^ N as u64); s ^= a[23]; a[24] = a[43].wrapping_mul(a[57] ^ N as u64); s ^= a[24]; a[25] = a[50].wrapping_mul(a[62] ^ N as u64); s ^= a[25]; a[26] = a[57].wrapping_mul(a[3] ^ N as u64); s ^= a[26]; a[27] = a[0].wrapping_mul(a[8] ^ N as u64); s ^= a[27]; a[28] = a[7].wrapping_mul(a[13] ^ N as u64); s ^= a[28]; a[29] = a[14].wrapping_mul(a[18] ^ N as u64); s ^= a[29]; a[30] = a[21].wrapping_mul(a[23] ^ N as u64); s ^= a[30]; a[31] = a[28].wrapping_mul(a[28] ^ N as u64); s ^= a[31]; a[32] = a[35].wrapping_mul(a[33] ^ N as u64); s ^= a[32]; a[33] = a[42].wrapping_mul(a[38] ^ N as u64); s ^= a[33]; a[34] = a[49].wrapping_mul(a[43] ^ N as u64); s ^= a[34]; a[35] = a[56].wrapping_mul(a[48] ^ N as u64); s ^= a[35]; a[36] = a[63].wrapping_mul(a[53] ^ N as u64); s ^= a[36]; a[37] = a[6].wrapping_mul(a[58] ^ N as u64); s ^= a[37]; a[38] = a[13].wrapping_mul(a[63] ^ N as u64); s ^= a[38]; a[39] = a[20].wrapping_mul(a[4] ^ N as u64); s ^= a[39]; s }
    #[inline(never)] pub fn keep() { std::hint::black_box([f::<0> as *const (), f::<1> as *const (), f::<2> as *const (), f::<3> as *const (), f::<4> as *const ()]); }
}
