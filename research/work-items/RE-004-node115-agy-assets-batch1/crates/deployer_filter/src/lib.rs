// SPDX-License-Identifier: MIT
#![allow(dead_code)]
use std::collections::BTreeSet;

#[cfg(not(test))]
mod alloc_shim {
    use std::alloc::{GlobalAlloc, Layout};

    unsafe extern "C" {
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    }

    pub struct Jem;
    unsafe impl GlobalAlloc for Jem {
        #[inline]
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if layout.align() <= 8 && layout.align() <= layout.size() {
                unsafe { _rjem_malloc(layout.size()) }
            } else {
                unsafe { _rjem_mallocx(layout.size(), layout.align().trailing_zeros() as i32) }
            }
        }
        #[inline]
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            let flags = if layout.align() <= 8 && layout.align() <= layout.size() {
                0
            } else {
                layout.align().trailing_zeros() as i32
            };
            unsafe { _rjem_sdallocx(ptr, layout.size(), flags) }
        }
    }

    #[global_allocator]
    static ALLOC: Jem = Jem;
}

#[derive(Clone, Copy, Eq, Debug)]
pub struct H160(pub [u8; 20]);
impl PartialEq for H160 {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.0.as_slice() == other.0.as_slice()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct User(pub H160);
impl User {
    #[inline]
    pub fn zero() -> Self {
        Self(H160([0u8; 20]))
    }
}

#[repr(C, align(8))]
pub struct TokenInfo {
    pad0: [u8; 0x142],
    pub deployer: Option<User>,
}

#[repr(C)]
pub struct ExchangeA {
    pad0: [u8; 0xa8],
    pub token_infos: Vec<TokenInfo>,
    pad1: [u8; 0x4a78 - 0xc0],
    pub admin: u64,
}

#[repr(C)]
pub struct ExchangeB {
    pad0: [u8; 0xa8],
    pub token_infos: Vec<TokenInfo>,
    pad1: [u8; 0x3f08 - 0xc0],
    pub admin: u64,
}

#[cfg(not(test))]
unsafe extern "Rust" {
    fn is_admin(admin: &u64, user: User) -> bool;
}

#[cfg(test)]
unsafe fn is_admin(admin: &u64, user: User) -> bool {
    *admin == 1 && user.0.0[19] == 0xaa
}

#[inline(never)]
pub fn collect_a(tokens: BTreeSet<u64>, exch: &ExchangeA, user: &User) -> Vec<u64> {
    tokens
        .into_iter()
        .filter(|&token| {
            let info = exch.token_infos.get(token as usize).unwrap();
            let u = *user;
            let expected = if unsafe { is_admin(&exch.admin, u) } || u == User::zero() {
                None
            } else {
                Some(u)
            };
            expected == info.deployer
        })
        .collect()
}

#[inline(never)]
pub fn collect_b(tokens: BTreeSet<u64>, exch: &ExchangeB, user: &User) -> Vec<u64> {
    tokens
        .into_iter()
        .filter(|&token| {
            let info = exch.token_infos.get(token as usize).unwrap();
            let u = *user;
            let expected = if unsafe { is_admin(&exch.admin, u) } || u == User::zero() {
                None
            } else {
                Some(u)
            };
            expected == info.deployer
        })
        .collect()
}

#[unsafe(no_mangle)]
pub fn keep(
    tokens: BTreeSet<u64>,
    a: &ExchangeA,
    b: &ExchangeB,
    user: &User,
) -> (Vec<u64>, Vec<u64>) {
    (
        std::hint::black_box(collect_a(tokens.clone(), a, user)),
        std::hint::black_box(collect_b(tokens, b, user)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_info(deployer: Option<User>) -> TokenInfo {
        TokenInfo { pad0: [0; 0x142], deployer }
    }

    #[test]
    fn layout_invariants() {
        assert_eq!(size_of::<TokenInfo>(), 0x158);
        assert_eq!(std::mem::offset_of!(TokenInfo, deployer), 0x142);
        assert_eq!(std::mem::offset_of!(ExchangeA, token_infos), 0xa8);
        assert_eq!(std::mem::offset_of!(ExchangeA, admin), 0x4a78);
        assert_eq!(std::mem::offset_of!(ExchangeB, token_infos), 0xa8);
        assert_eq!(std::mem::offset_of!(ExchangeB, admin), 0x3f08);
    }

    #[test]
    fn filter_semantics_and_growth() {
        let u1 = User(H160([1; 20]));
        let u2 = User(H160([2; 20]));
        let admin_u = User(H160([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xaa]));
        let mk_vec = || vec![
            mk_info(None),
            mk_info(Some(u1)),
            mk_info(Some(u2)),
            mk_info(Some(u1)),
            mk_info(None),
            mk_info(Some(u1)),
            mk_info(Some(u1)),
            mk_info(Some(u1)),
        ];
        let ea = ExchangeA { pad0: [0; 0xa8], token_infos: mk_vec(), pad1: [0; 0x4a78 - 0xc0], admin: 1 };
        let eb = ExchangeB { pad0: [0; 0xa8], token_infos: mk_vec(), pad1: [0; 0x3f08 - 0xc0], admin: 1 };
        let all: BTreeSet<u64> = (0..8).collect();

        // Regular user matches Some(u1) (>4 elements exercises Vec growth)
        assert_eq!(collect_a(all.clone(), &ea, &u1), vec![1, 3, 5, 6, 7]);
        assert_eq!(collect_b(all.clone(), &eb, &u1), vec![1, 3, 5, 6, 7]);
        // Zero user matches None deployers
        assert_eq!(collect_a(all.clone(), &ea, &User::zero()), vec![0, 4]);
        assert_eq!(collect_b(all.clone(), &eb, &User::zero()), vec![0, 4]);
        // Admin user matches None deployers
        assert_eq!(collect_a(all.clone(), &ea, &admin_u), vec![0, 4]);
        assert_eq!(collect_b(all.clone(), &eb, &admin_u), vec![0, 4]);
        // Empty set returns empty vec
        assert!(collect_a(BTreeSet::new(), &ea, &u1).is_empty());
    }
}
