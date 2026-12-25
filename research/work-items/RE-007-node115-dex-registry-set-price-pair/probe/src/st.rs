// SPDX-License-Identifier: MIT
// Layout stand-ins: St (layout A, head 0x1330) and St1 (layout B, head 0x7c0) share Body.
use crate::l1map::L1Map;
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Kind { A, B, C, D }
#[derive(Clone, Copy)]
pub struct Px { pub a: f64, pub b: f64 }
#[cfg(not(px0))]
#[repr(C)]
pub struct V { pub pre: [u64; 7], pub px: Px, pub rest: [u64; 7] }
#[cfg(px0)]
#[repr(C)]
pub struct V { pub px: Px, pub pre: [u64; 7], pub rest: [u64; 7] }
pub type K = [u64; 22];
#[repr(C)]
pub struct St {
    pub head: [u8; 0x1330],
    pub body: Body,
}
#[repr(C)]
pub struct St1 {
    pub head: [u8; 0x7c0],
    pub body: Body,
}
#[repr(C)]
pub struct Body {
    pad0: [u8; 0x1760 - 0x1330],
    pub e1760: Px,
    pad1: [u8; 0x4940 - 0x1770],
    pub e4940: Px,
    pad2: [u8; 0x49f8 - 0x4950],
    pub e49f8: Px,
    pad3: [u8; 0x4bc8 - 0x4a08],
    pub coll: L1Map<K, V>,
    pad4: [u8; 0x10],
    pub e4bf8: Px,
}
macro_rules! set_px_for {
    ($st:ty, $name:ident, $after:ident) => {
        #[inline(never)]
        pub fn $after(st: &mut $st, k: Kind) { core::hint::black_box((st as *mut $st, k)); }

        pub fn $name(st: &mut $st, kind: Kind, a: f64, b: f64) {
            #[cfg(direct)]
            {
                match kind {
                    Kind::A => st.body.e1760 = Px { a, b },
                    Kind::B => {
                        st.body.e4bf8 = Px { a, b };
                        for (_, v) in st.body.coll.iter_mut() { v.px = Px { a, b }; }
                    }
                    Kind::C => st.body.e4940 = Px { a, b },
                    Kind::D => st.body.e49f8 = Px { a, b },
                }
                $after(st, kind);
                return;
            }
            #[allow(unreachable_code)]
            let targets: Vec<&mut Px> = match kind {
                Kind::A => vec![&mut st.body.e1760],
                Kind::B => std::iter::once(&mut st.body.e4bf8).chain(st.body.coll.iter_mut().map(|(_, v)| &mut v.px)).collect(),
                Kind::C => vec![&mut st.body.e4940],
                Kind::D => vec![&mut st.body.e49f8],
            };
            for p in targets { *p = Px { a, b }; }
            $after(st, kind);
        }
    };
}
set_px_for!(St1, set_px_b, after_b);
set_px_for!(St, set_px_a, after_a);
