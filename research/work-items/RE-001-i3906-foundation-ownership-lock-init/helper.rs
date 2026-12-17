// Independently authored, MIT. ABI boundaries inferred from node #115.
use std::sync::atomic::{AtomicU32, Ordering};
use std::mem::MaybeUninit;
#[repr(C)]
pub struct Identity { pub words: [u64; 4], pub enabled: bool }
#[repr(C)]
pub struct Cell { pub value: MaybeUninit<Identity>, pub state: AtomicU32 }
#[repr(C)]
pub struct Capture { pub name: *const u8, pub len: usize, pub cell: *mut Cell, pub flag: *mut u8 }
#[repr(C)]
pub struct Name { pub capacity: usize, pub data: *mut u8, pub len: usize }
#[repr(C)]
pub struct Location { pub file: &'static str, pub line: u32, pub column: u32 }
static ONCE_LOCATION: Location = Location { file: "library/std/src/sync/once.rs", line: 219, column: 20 };
static TAKE_LOCATION: Location = Location { file: "library/std/src/sync/once.rs", line: 219, column: 49 };
static ID_LOCATION: Location = Location { file: "base/src/lazy_mutex.rs", line: 35, column: 29 };
#[repr(C)]
pub struct Table { pub drop: usize, pub size: usize, pub align: usize, pub by_value: unsafe fn(*mut *mut Capture, *const u8), pub by_mut: unsafe fn(*mut *mut Capture, *const u8) }
static CALLBACK_TABLE: Table = Table { drop: 0, size: 8, align: 8, by_value: consume, by_mut: consume };
unsafe extern "Rust" {
    #[cold]
    fn once(state: *const AtomicU32, force: bool, context: *mut *mut Capture, table: *const Table, location: *const Location);
    fn allocate(size: usize) -> *mut u8;
    fn allocation_error(align: usize, size: usize) -> !;
    #[cold]
    fn taken(location: *const Location) -> !;

}
unsafe extern "Rust" { fn construct(name: Name, location: &Location) -> Identity; }
#[no_mangle]
#[cold]
pub unsafe fn initialize(cell: *mut Cell, name: *const u8, len: usize) {
    if (*cell).state.load(Ordering::Acquire) == 0 { return; }
    let mut flag = MaybeUninit::<u8>::uninit();
    let mut capture = Capture { name, len, cell, flag: flag.as_mut_ptr() };
    let mut context = &mut capture as *mut Capture;
    once(&(*cell).state, true, &mut context, &CALLBACK_TABLE, &ONCE_LOCATION);
}
#[no_mangle]
pub unsafe fn consume(context: *mut *mut Capture, _once_state: *const u8) {
    let capture = &mut **context;
    let name = capture.name;
    let len = capture.len;
    let cell = capture.cell;
    capture.name = std::ptr::null();
    if name.is_null() { taken(&TAKE_LOCATION); }
    if len > isize::MAX as usize { allocation_error(0, len); }
    let data = if len == 0 { 1 as *mut u8 } else {
        let p = allocate(len);
        if p.is_null() { allocation_error(1, len); }
        std::ptr::copy_nonoverlapping(name, p, len);
        p
    };
    let owned = Name { capacity: len, data, len };
    let mut value = construct(owned, &ID_LOCATION);
    value.enabled = true;
    (*cell).value.write(value);
}
