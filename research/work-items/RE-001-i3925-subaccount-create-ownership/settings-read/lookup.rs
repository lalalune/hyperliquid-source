// MIT. Model the initialized fields of the 120-byte settings result.
use std::num::NonZeroU32;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Extra {
    values: [f64; 8],
    kind: NonZeroU32,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Settings {
    base: [f64; 5],
    extra: Option<Extra>,
    last: f64,
}
#[repr(C)]
pub struct Stored {
    enabled: u64,
    value: Settings,
}
#[repr(C)]
pub struct State {
    prefix: [u8; 104],
    defaults: [f64; 4],
    gap: [u8; 40],
    index: u64,
}
extern "Rust" {
    fn find(index: &u64, key: &[u8; 20]) -> *const Stored;
}
#[no_mangle]
pub unsafe fn settings(state: &State, key: &[u8; 20]) -> Settings {
    let blank = || Settings {
        base: [0.; 5],
        extra: None,
        last: 0.,
    };
    if *key == [255; 20] || *key == [254; 20] {
        return blank();
    }
    let row = find(&state.index, key);
    if !row.is_null() && (*row).enabled as u8 != 0 {
        return (*row).value;
    }
    let [a, b, c, d] = state.defaults;
    Settings {
        base: [a, b, c, d, 0.],
        last: 1.,
        ..blank()
    }
}
