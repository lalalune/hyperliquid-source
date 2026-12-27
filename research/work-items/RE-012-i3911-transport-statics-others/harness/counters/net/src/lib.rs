//! The TCP counters of net_utils (net_utils/src/tcp): traffic registry, lz4 registry with its sampler, their report tasks, and the
//! stream constructor. `bulk0`, `maps` and `hashes` only fill the crate, so that shared library code gets units of its own.
use std::net::Ipv4Addr;
pub mod lz4_stats;
pub mod traffic_recorder;
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction { In, Out }
/// Compared as port, direction, address (0x476f099..0x476f0af); hashed as direction, address, port (0x4767140).
#[derive(Clone, Copy, Eq)]
#[repr(transparent)]
pub struct RegistryKey((Ipv4Addr, u16, Direction));
impl PartialEq for RegistryKey {
    fn eq(&self, other: &Self) -> bool {
        let (ip, port, direction) = self.0;
        let (other_ip, other_port, other_direction) = other.0;
        port == other_port && direction == other_direction && ip == other_ip
    }
}
impl std::hash::Hash for RegistryKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        let (ip, port, direction) = &self.0;
        direction.hash(state);
        ip.hash(state);
        port.hash(state);
    }
}
#[inline(never)]
pub fn keep() {
    std::hint::black_box([lz4_stats::Stream::new as *const (), lz4_stats::totals as *const (), lz4_stats::Compression::record as *const (), traffic_recorder::totals as *const ()]);
    bulk0::keep();
    arcs::keep();
    maps::keep();
    hashes::keep();
}
mod bulk0 {
    #[inline(never)] pub fn f<const N: usize>(a: &mut [u64; 64]) -> u64 { let mut s = 0u64; a[0] = a[3].wrapping_mul(a[1] ^ N as u64); s ^= a[0]; a[1] = a[10].wrapping_mul(a[6] ^ N as u64); s ^= a[1]; a[2] = a[17].wrapping_mul(a[11] ^ N as u64); s ^= a[2]; a[3] = a[24].wrapping_mul(a[16] ^ N as u64); s ^= a[3]; a[4] = a[31].wrapping_mul(a[21] ^ N as u64); s ^= a[4]; a[5] = a[38].wrapping_mul(a[26] ^ N as u64); s ^= a[5]; a[6] = a[45].wrapping_mul(a[31] ^ N as u64); s ^= a[6]; a[7] = a[52].wrapping_mul(a[36] ^ N as u64); s ^= a[7]; a[8] = a[59].wrapping_mul(a[41] ^ N as u64); s ^= a[8]; a[9] = a[2].wrapping_mul(a[46] ^ N as u64); s ^= a[9]; a[10] = a[9].wrapping_mul(a[51] ^ N as u64); s ^= a[10]; a[11] = a[16].wrapping_mul(a[56] ^ N as u64); s ^= a[11]; a[12] = a[23].wrapping_mul(a[61] ^ N as u64); s ^= a[12]; a[13] = a[30].wrapping_mul(a[2] ^ N as u64); s ^= a[13]; a[14] = a[37].wrapping_mul(a[7] ^ N as u64); s ^= a[14]; a[15] = a[44].wrapping_mul(a[12] ^ N as u64); s ^= a[15]; a[16] = a[51].wrapping_mul(a[17] ^ N as u64); s ^= a[16]; a[17] = a[58].wrapping_mul(a[22] ^ N as u64); s ^= a[17]; a[18] = a[1].wrapping_mul(a[27] ^ N as u64); s ^= a[18]; a[19] = a[8].wrapping_mul(a[32] ^ N as u64); s ^= a[19]; a[20] = a[15].wrapping_mul(a[37] ^ N as u64); s ^= a[20]; a[21] = a[22].wrapping_mul(a[42] ^ N as u64); s ^= a[21]; a[22] = a[29].wrapping_mul(a[47] ^ N as u64); s ^= a[22]; a[23] = a[36].wrapping_mul(a[52] ^ N as u64); s ^= a[23]; a[24] = a[43].wrapping_mul(a[57] ^ N as u64); s ^= a[24]; a[25] = a[50].wrapping_mul(a[62] ^ N as u64); s ^= a[25]; a[26] = a[57].wrapping_mul(a[3] ^ N as u64); s ^= a[26]; a[27] = a[0].wrapping_mul(a[8] ^ N as u64); s ^= a[27]; a[28] = a[7].wrapping_mul(a[13] ^ N as u64); s ^= a[28]; a[29] = a[14].wrapping_mul(a[18] ^ N as u64); s ^= a[29]; a[30] = a[21].wrapping_mul(a[23] ^ N as u64); s ^= a[30]; a[31] = a[28].wrapping_mul(a[28] ^ N as u64); s ^= a[31]; a[32] = a[35].wrapping_mul(a[33] ^ N as u64); s ^= a[32]; a[33] = a[42].wrapping_mul(a[38] ^ N as u64); s ^= a[33]; a[34] = a[49].wrapping_mul(a[43] ^ N as u64); s ^= a[34]; a[35] = a[56].wrapping_mul(a[48] ^ N as u64); s ^= a[35]; a[36] = a[63].wrapping_mul(a[53] ^ N as u64); s ^= a[36]; a[37] = a[6].wrapping_mul(a[58] ^ N as u64); s ^= a[37]; a[38] = a[13].wrapping_mul(a[63] ^ N as u64); s ^= a[38]; a[39] = a[20].wrapping_mul(a[4] ^ N as u64); s ^= a[39]; s }
    #[inline(never)] pub fn keep() { std::hint::black_box([f::<0> as *const (), f::<1> as *const (), f::<2> as *const (), f::<3> as *const (), f::<4> as *const ()]); }
}
/// Other shared counters of the same crate: they keep `Arc::default` in a codegen unit of its own.
mod arcs {
    use std::sync::Arc;
    macro_rules! each { ($($n:literal)*) => { std::hint::black_box([$(<Arc<[u64; $n]> as Default>::default as *const ()),*]) } }
    #[inline(never)] pub fn keep() { each!(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32); }
}
/// Other maps of the same crate: they keep the hashbrown functions in a codegen unit of their own.
mod maps {
    use std::collections::HashMap;
    #[inline(never)]
    pub fn f<const N: usize>(h: &mut HashMap<[u16; N], u64>, k: [u16; N]) -> Option<u64> { *h.entry(k).or_insert(0) += 1; h.insert(k, 1); h.remove(&k) }
    #[inline(never)] pub fn keep() { std::hint::black_box([f::<1> as *const (), f::<2> as *const (), f::<3> as *const (), f::<4> as *const (), f::<5> as *const (), f::<6> as *const (), f::<7> as *const (), f::<8> as *const (), f::<9> as *const (), f::<10> as *const (), f::<11> as *const (), f::<12> as *const (), f::<13> as *const (), f::<14> as *const (), f::<15> as *const (), f::<16> as *const (), f::<17> as *const (), f::<18> as *const (), f::<19> as *const (), f::<20> as *const (), f::<21> as *const (), f::<22> as *const (), f::<23> as *const (), f::<24> as *const (), f::<25> as *const (), f::<26> as *const (), f::<27> as *const (), f::<28> as *const (), f::<29> as *const (), f::<30> as *const (), f::<31> as *const (), f::<32> as *const ()]); }
}
mod hashes {
    use std::hash::{BuildHasher, RandomState};
    #[inline(never)] pub fn keep() {
        std::hint::black_box(RandomState::hash_one::<&[u16; 1]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 2]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 3]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 4]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 5]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 6]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 7]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 8]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 9]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 10]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 11]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 12]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 13]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 14]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 15]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 16]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 17]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 18]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 19]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 20]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 21]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 22]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 23]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 24]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 25]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 26]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 27]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 28]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 29]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 30]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 31]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 32]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 33]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 34]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 35]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 36]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 37]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 38]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 39]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 40]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 41]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 42]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 43]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 44]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 45]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 46]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 47]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 48]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 49]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 50]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 51]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 52]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 53]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 54]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 55]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 56]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 57]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 58]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 59]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 60]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 61]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 62]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 63]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 64]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 65]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 66]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 67]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 68]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 69]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 70]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 71]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 72]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 73]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 74]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 75]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 76]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 77]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 78]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 79]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 80]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 81]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 82]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 83]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 84]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 85]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 86]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 87]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 88]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 89]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 90]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 91]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 92]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 93]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 94]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 95]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 96]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 97]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 98]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 99]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 100]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 101]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 102]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 103]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 104]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 105]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 106]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 107]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 108]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 109]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 110]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 111]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 112]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 113]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 114]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 115]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 116]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 117]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 118]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 119]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 120]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 121]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 122]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 123]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 124]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 125]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 126]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 127]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 128]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 129]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 130]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 131]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 132]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 133]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 134]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 135]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 136]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 137]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 138]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 139]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 140]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 141]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 142]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 143]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 144]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 145]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 146]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 147]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 148]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 149]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 150]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 151]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 152]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 153]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 154]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 155]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 156]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 157]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 158]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 159]> as *const ());
        std::hint::black_box(RandomState::hash_one::<&[u16; 160]> as *const ());
    }
}
