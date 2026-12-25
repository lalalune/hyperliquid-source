//! The value the limited decoder returns, as its #115 destructor 0x26aa030 frees it.
//! Each module is a codegen unit of its own, as the node keeps these drops apart.

#[allow(unused_macros)]
macro_rules! filler {
    ($($name:ident)*) => { $(
        /// Unrelated work, which only gives this module the size of a codegen unit of its own.
        #[inline(never)]
        pub fn $name(x: &mut [u64; 8], k: u64) -> u64 {
            let mut s = k;
            for i in 0..8 {
                s = s.wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(i as u32 + 1) ^ x[(i + 3) % 8];
                x[i] = x[i].wrapping_add(s) ^ (s >> 17);
            }
            s
        }
    )* };
}

pub mod maps {
    filler!(m0 m1 m2 m3 m4 m5 m6 m7 m8 m9 m10 m11 m12 m13 m14 m15 m16 m17 m18 m19 m20 m21 m22 m23 m24 m25 m26 m27 m28 m29 m30 m31 m32 m33 m34 m35 m36 m37 m38 m39 m40 m41 m42 m43 m44 m45 m46 m47);
    use std::collections::{BTreeMap, VecDeque};

    /// The two owned forms of the target's L1Map: 0x20 bytes, 96 bytes per entry.
    pub enum L1Map {
        List(VecDeque<[u64; 12]>),
        Map(BTreeMap<u64, [u64; 11]>),
    }

    pub struct SignatureMaps {
        pub left: L1Map,
        pub right: L1Map,
    }

    pub enum GreetingHash {
        Signatures(Vec<[u64; 9]>, Vec<[u64; 9]>),
        Maps(SignatureMaps),
        Fixed(Box<[u64; 0x1830 / 8]>),
    }

    /// Other owners of the map pair, as in the node, which frees it out of line.
    #[inline(never)]
    pub unsafe fn pair_drops(d: [*mut SignatureMaps; 3]) {
        std::ptr::drop_in_place(d[0]);
        std::ptr::drop_in_place(d[1]);
        std::ptr::drop_in_place(d[2]);
    }

    /// Other owners of the tree, which the node frees out of line (0x2478910).
    #[inline(never)]
    pub unsafe fn tree_drops(d: [*mut BTreeMap<u64, [u64; 11]>; 4]) {
        for at in d {
            std::ptr::drop_in_place(at);
        }
    }
}

pub mod iter {
    filler!(i0 i1 i2 i3 i4 i5 i6 i7 i8 i9 i10 i11 i12 i13 i14 i15 i16 i17 i18 i19 i20 i21 i22 i23 i24 i25 i26 i27 i28 i29 i30 i31 i32 i33 i34 i35 i36 i37 i38 i39 i40 i41 i42 i43 i44 i45 i46 i47);
    use std::collections::BTreeMap;

    /// Other users of the map iterator, which keep dying_next out of line (0x2448aa0).
    #[inline(never)]
    pub fn other_maps(maps: Vec<BTreeMap<u64, [u64; 11]>>, last: BTreeMap<u64, [u64; 11]>) -> u64 {
        let mut sum = 0u64;
        for map in maps {
            for (key, value) in map {
                sum ^= key ^ value[3];
            }
        }
        for (key, value) in last {
            sum = sum.rotate_left(3) ^ key ^ value[5];
        }
        sum
    }
}

pub mod message {
    filler!(r0 r1 r2 r3 r4 r5 r6 r7 r8 r9 r10 r11 r12 r13 r14 r15 r16 r17 r18 r19 r20 r21 r22 r23 r24 r25 r26 r27 r28 r29 r30 r31 r32 r33 r34 r35 r36 r37 r38 r39 r40 r41 r42 r43 r44 r45 r46 r47);
    use crate::maps::GreetingHash;
    use bincode_fork::DecodeError;
    use std::hint::black_box;

    /// 0xa0 bytes. Only the first form owns storage. The Err niche of the result is
    /// 0x8000000000000005: the five forms after the first one take the niche values below it.
    pub enum Message {
        State {
            blob: Vec<u8>,
            hash: GreetingHash,
            rest: [u64; 9],
        },
        Heights([u64; 3]),
        Kind2,
        Kind3,
        Kind4,
        Kind5,
    }

    pub type Decoded = Result<Message, DecodeError>;

    #[inline(never)]
    pub unsafe fn result_drops(c: [*mut Decoded; 2]) {
        let free: unsafe fn(*mut Decoded) = std::ptr::drop_in_place;
        for at in c {
            black_box(free)(at);
        }
    }

    /// The greeting and the map pair are also freed on their own in this unit (0x26b1a50 calls 0x26b7430).
    #[inline(never)]
    pub unsafe fn message_drops(c: [*mut Message; 2], d: [*mut crate::maps::SignatureMaps; 2]) {
        let free: unsafe fn(*mut Message) = std::ptr::drop_in_place;
        for at in c {
            black_box(free)(at);
        }
        std::ptr::drop_in_place(d[0]);
        std::ptr::drop_in_place(d[1]);
    }

    /// I/O errors are freed elsewhere in this unit too; the node calls 0x26ae520 for them.
    #[inline(never)]
    pub unsafe fn io_drops(e: [*mut std::io::Error; 3]) {
        std::ptr::drop_in_place(e[0]);
        std::ptr::drop_in_place(e[1]);
        std::ptr::drop_in_place(e[2]);
    }
}
