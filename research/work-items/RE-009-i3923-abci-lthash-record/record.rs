#[derive(Clone, Copy)]
#[repr(C)]
struct Stamp {
    date: u32,
    seconds: u32,
    nanos: u32,
}

#[repr(C)]
struct Record {
    first: i64,
    unknown: [std::mem::MaybeUninit<u8>; 64],
    writer: Writer,
    date: u32,
    time: Stamp,
    hourly: u8,
    hour: std::mem::MaybeUninit<u8>,
    immediate: u8,
}

#[repr(C)]
struct Writer {
    first: i64,
    payload: [u64; 9],
}

impl Drop for Writer {
    #[inline(never)]
    fn drop(&mut self) {
        extern "Rust" {
            fn release_writer(writer: &mut Writer);
        }
        unsafe { release_writer(self) }
    }
}

#[repr(C)]
struct Change {
    date: u32,
    hourly: u8,
    hour: std::mem::MaybeUninit<u8>,
    path: String,
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Stamp>() == 12);
    assert!(size_of::<Record>() == 176);
    assert!(offset_of!(Record, writer) == 72);
    assert!(offset_of!(Record, date) == 152);
    assert!(offset_of!(Record, time) == 156);
    assert!(offset_of!(Record, hourly) == 168);
    assert!(offset_of!(Record, hour) == 169);
    assert!(offset_of!(Record, immediate) == 170);
    assert!(size_of::<Option<Change>>() == 32);
    assert!(offset_of!(Change, hourly) == 4);
    assert!(offset_of!(Change, hour) == 5);
    assert!(offset_of!(Db, records) == 40);
    assert!(size_of::<Db>() == 216);
    assert!(offset_of!(Change, path) == 8);
};

extern "Rust" {
    fn refresh(record: &mut Record, now: Stamp) -> Option<Change>;
    fn open_writer(path: String) -> Writer;
    static ENABLED: std::sync::atomic::AtomicU8;
    fn inner(writer: &mut Writer) -> *mut u8;
    fn try_flush(handle: *mut u8) -> Option<std::ptr::NonNull<u8>>;
    fn discard(error: &mut std::ptr::NonNull<u8>);
}

macro_rules! record {
    ($name:ident, $emit:ident, $key:ty, $value:ty) => {
        #[inline(never)]
        unsafe fn $name(r: &mut Record, now: Stamp, row: Row<'_, $key, $value>) {
            extern "Rust" {
                fn $emit(writer: &mut Writer, now: Stamp, row: Row<'_, $key, $value>);
            }
            let change = refresh(r, now);
            let w = &mut r.writer;
            if w.first == i64::MIN {
                return;
            }
            if let Some(c) = change {
                *w = open_writer(c.path);
                r.date = c.date;
                r.hourly = c.hourly;
                r.hour = c.hour;
            }
            $emit(w, now, row);
            r.time = now;
            if r.immediate != 0
                && ENABLED.load(std::sync::atomic::Ordering::Relaxed) != 0
                && w.first != i64::MIN
            {
                if let Some(mut error) = try_flush(inner(w)) {
                    discard(&mut error);
                }
            }
        }
    };
}

record!(acct_record, emit_account, [u8; 20], CompactAccount);
record!(code_record, emit_code, [u8; 32], super::Code);
record!(slot_record, emit_slot, Key, U256);
