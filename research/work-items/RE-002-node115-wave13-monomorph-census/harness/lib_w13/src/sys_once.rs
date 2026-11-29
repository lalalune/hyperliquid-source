#![forbid(unsafe_code)]
#![allow(dead_code)]

use crate::{CU64, DU64};
use std::sync::{LazyLock, Once, OnceLock};

#[inline(never)]
fn ex_once<T: Default + 'static>(n: usize) {
    let once = Once::new();
    let mut slot: Option<T> = None;
    once.call_once(|| {
        slot = Some(core::hint::black_box(T::default()));
    });
    core::hint::black_box(&slot);

    let cell: OnceLock<T> = OnceLock::new();
    let r1 = cell.get_or_init(|| core::hint::black_box(T::default()));
    core::hint::black_box(r1);

    let cell2: OnceLock<T> = OnceLock::new();
    let bias = core::hint::black_box(n);
    let r2 = cell2.get_or_init(|| {
        let _ = core::hint::black_box(bias);
        T::default()
    });
    core::hint::black_box(r2);

    let lazy: LazyLock<T> = LazyLock::new(|| core::hint::black_box(T::default()));
    core::hint::black_box(&*lazy);
}

pub fn run_once(n: usize) {
    ex_once::<()>(n);
    ex_once::<bool>(n);
    ex_once::<u32>(n);
    ex_once::<u64>(n);
    ex_once::<u128>(n);
    ex_once::<String>(n);
    ex_once::<Vec<u8>>(n);
    ex_once::<CU64<2>>(n);
    ex_once::<CU64<3>>(n);
    ex_once::<CU64<4>>(n);
    ex_once::<CU64<6>>(n);
    ex_once::<CU64<8>>(n);
    ex_once::<CU64<12>>(n);
    ex_once::<DU64<1>>(n);
    ex_once::<DU64<2>>(n);
    ex_once::<DU64<4>>(n);
    ex_once::<DU64<8>>(n);
}
