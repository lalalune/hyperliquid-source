// Shared body of every hl_rsc_f_drop_* library crate (each crate has its own codegen-units, so the same
// std drop glue is instantiated in several CGU contexts). Only std generics over std types or over the
// derive-free layout stand-ins in `standin` are exercised; no harness closure reaches a std generic.
use std::hint::black_box;

pub mod standin {
    //! Pure layout stand-ins: #[repr(C)] structs with no trait impls at all.
    use std::collections::hash_map::DefaultHasher;
    use std::collections::HashMap;
    use std::hash::BuildHasherDefault;
    use std::sync::LazyLock;

    pub type H = BuildHasherDefault<DefaultHasher>;
    /// 32-byte buckets, 8-byte field, LazyLock<Vec<256-byte POD>> (fn-pointer initialiser).
    #[repr(C)]
    pub struct S {
        pub m: HashMap<[u64; 2], [u64; 2], H>,
        pub x: u64,
        pub lz: LazyLock<Vec<[u64; 32]>>,
    }
    /// 40 bytes of POD, 20-byte-bucket map, 8-byte field, LazyLock<Vec<256-byte POD>>, then [S; 4].
    #[repr(C)]
    pub struct T {
        pub a: [u64; 5],
        pub m: HashMap<u32, [u32; 4], H>,
        pub x: u64,
        pub lz: LazyLock<Vec<[u64; 32]>>,
        pub arr: [S; 4],
    }
}

use standin::{S, T};

pub static DROP_S: unsafe fn(*mut S) = core::ptr::drop_in_place::<S>;
pub static DROP_S4: unsafe fn(*mut [S; 4]) = core::ptr::drop_in_place::<[S; 4]>;
pub static DROP_T: unsafe fn(*mut T) = core::ptr::drop_in_place::<T>;
pub static BOX_T: fn(Box<T>) = core::mem::drop::<Box<T>>;

pub mod m_c {
    use std::backtrace::Backtrace;
    pub static DB: unsafe fn(*mut Backtrace) = core::ptr::drop_in_place::<Backtrace>;
    pub static DOB: unsafe fn(*mut Option<Backtrace>) = core::ptr::drop_in_place::<Option<Backtrace>>;
    pub static DBB: fn(Box<Backtrace>) = core::mem::drop::<Box<Backtrace>>;
    pub static DVB: unsafe fn(*mut Vec<Backtrace>) = core::ptr::drop_in_place::<Vec<Backtrace>>;
    #[inline(never)]
    pub fn capture() -> Backtrace { Backtrace::force_capture() }
    #[inline(never)]
    pub fn render(b: &Backtrace) -> usize { format!("{b}").len() ^ format!("{b:?}").len() }
}

pub fn run_all(n: usize) -> usize {
    let mut k = n;
    k ^= black_box(DROP_S as usize) ^ black_box(DROP_S4 as usize) ^ black_box(DROP_T as usize);
    k ^= black_box(BOX_T as usize);
    k ^= black_box(m_c::DB as usize) ^ black_box(m_c::DOB as usize) ^ black_box(m_c::DBB as usize);
    k ^= black_box(m_c::DVB as usize);
    if n == 3 {
        let b = m_c::capture();
        k ^= m_c::render(&b);
    }
    k
}
