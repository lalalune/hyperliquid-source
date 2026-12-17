#![no_std]
#[repr(C)]
pub struct Output([u64; 6]);
extern "C" {
    fn run_add(ptr: *const u8, len: usize, fee: u64, gas: u64) -> Output;
    fn run_mul(ptr: *const u8, len: usize, fee: u64, gas: u64) -> Output;
    fn run_pair(ptr: *const u8, len: usize, item: u64, base: u64, gas: u64) -> Output;
}

#[no_mangle]
pub unsafe extern "C" fn add(ptr: *const u8, len: usize, gas: u64) -> Output {
    run_add(ptr, len, 150, gas)
}

#[no_mangle]
pub unsafe extern "C" fn mul(ptr: *const u8, len: usize, gas: u64) -> Output {
    run_mul(ptr, len, 6000, gas)
}

#[no_mangle]
pub unsafe extern "C" fn pair(ptr: *const u8, len: usize, gas: u64) -> Output {
    run_pair(ptr, len, 34000, 45000, gas)
}

type Callback = unsafe extern "C" fn(*const u8, usize, u64) -> Output;
extern "C" {
    fn recover(p: *const u8, n: usize, gas: u64) -> Output;
    fn modexp(p: *const u8, n: usize, gas: u64) -> Output;
    fn blake(p: *const u8, n: usize, gas: u64) -> Output;
    fn kzg(p: *const u8, n: usize, gas: u64) -> Output;
}

#[repr(C)]
struct Record {
    key: [u8; 20],
    callback: Callback,
    divisor: u64,
}

macro_rules! routes {
    ($($id:ident $key:literal $callback:ident $scale:literal),+) => {
        $(
            static $id: Record = {
                let mut key = [0; 20];
                key[19] = $key;
                Record { key, callback: $callback, divisor: $scale }
            };
        )+

        #[no_mangle]
        pub fn select(key: &[u8; 20]) -> Option<(Callback, u64)> {
            let record = $(if key == &$id.key { &$id } else)+ { return None };
            Some((record.callback, record.divisor))
        }
    };
}

routes!(REC 1 recover 5, MOD 5 modexp 10, ADD 6 add 10, MUL 7 mul 10,
        PAIR 8 pair 10, BLAKE 9 blake 10, KZG 10 kzg 40);
