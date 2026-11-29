#![forbid(unsafe_code)]
#![allow(dead_code)]

use crate::{CU128, CU32, CU64, DU64};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::sync::{LazyLock, Once, OnceLock};

#[inline(never)]
fn make_val<T: Default>() -> T {
    core::hint::black_box(T::default())
}

#[inline(never)]
fn ex_once_lock<T: Default + Send + Sync + 'static>() {
    let cell: OnceLock<T> = OnceLock::new();
    let r = cell.get_or_init(make_val::<T>);
    core::hint::black_box(r);
    let o = Once::new();
    o.call_once(|| {
        core::hint::black_box(make_val::<T>());
    });
    let lazy: LazyLock<T, fn() -> T> = LazyLock::new(make_val::<T>);
    core::hint::black_box(&*lazy);
    core::hint::black_box(cell);
}

macro_rules! def_tl {
    ($name:ident, $ty:ty) => {
        thread_local! {
            static $name: RefCell<$ty> = RefCell::new(make_val::<$ty>());
        }
        #[inline(never)]
        fn use_tl_rc(f: &'static std::thread::LocalKey<RefCell<$ty>>) {
            f.with(|c| {
                let _ = core::hint::black_box(c.borrow());
                let _ = core::hint::black_box(c.borrow_mut());
            });
        }
    };
}

thread_local! {
    static TL_U64: Cell<u64> = const { Cell::new(0) };
    static TL_U128: Cell<u128> = const { Cell::new(0) };
    static TL_STR: RefCell<String> = RefCell::new(String::new());
    static TL_VEC: RefCell<Vec<u8>> = RefCell::new(Vec::new());
    static TL_BT: RefCell<BTreeMap<u64, u64>> = RefCell::new(BTreeMap::new());
    static TL_C4: RefCell<CU64<4>> = RefCell::new(CU64([0; 4]));
    static TL_C8: RefCell<CU64<8>> = RefCell::new(CU64([0; 8]));
    static TL_D4: RefCell<DU64<4>> = RefCell::new(DU64([0; 4]));
}

#[inline(never)]
fn ex_string(n: usize) {
    let mut s = String::new();
    for _ in 0..n {
        s.push_str("abc");
        s.push('x');
    }
    let _ = core::hint::black_box(String::from_utf8(s.clone().into_bytes()));
    s.reserve(n);
    s.truncate(1);
    core::hint::black_box(s);
}

pub fn run_once_tl(n: usize) {
    ex_once_lock::<bool>();
    ex_once_lock::<u8>();
    ex_once_lock::<u32>();
    ex_once_lock::<u64>();
    ex_once_lock::<u128>();
    ex_once_lock::<String>();
    ex_once_lock::<Vec<u8>>();
    ex_once_lock::<BTreeMap<u64, u64>>();
    ex_once_lock::<CU32<3>>();
    ex_once_lock::<CU32<5>>();
    ex_once_lock::<CU64<2>>();
    ex_once_lock::<CU64<3>>();
    ex_once_lock::<CU64<4>>();
    ex_once_lock::<CU64<6>>();
    ex_once_lock::<CU64<8>>();
    ex_once_lock::<CU64<12>>();
    ex_once_lock::<CU64<16>>();
    ex_once_lock::<CU128<2>>();
    ex_once_lock::<DU64<2>>();
    ex_once_lock::<DU64<4>>();
    ex_once_lock::<DU64<8>>();

    TL_U64.with(|c| c.set(core::hint::black_box(n as u64)));
    TL_U128.with(|c| c.set(core::hint::black_box(n as u128)));
    TL_STR.with(|c| { c.borrow_mut().push('a'); });
    TL_VEC.with(|c| { c.borrow_mut().push(1); });
    TL_BT.with(|c| { c.borrow_mut().insert(1, 2); });
    TL_C4.with(|c| { core::hint::black_box(c.borrow()); });
    TL_C8.with(|c| { core::hint::black_box(c.borrow()); });
    TL_D4.with(|c| { core::hint::black_box(c.borrow()); });
    ex_string(n);
}
