#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use node115_base::registration::Registration;
use std::fs::File;
struct Window {
    writer: Option<Record>,
    directory: String,
    registration: Registration,
    tail: [u8; 24],
}
struct Record {
    buffer: Option<Buffer>,
    path: String,
    gate: [u64; 3],
}
#[repr(C)]
struct Buffer {
    bytes: Vec<u8>,
    panicked: bool,
    file: File,
}
unsafe extern "Rust" {
    fn finish(b: &mut Buffer);
    fn prepare(r: &mut Record) -> &mut Buffer;
    fn flush(b: &mut Buffer) -> std::io::Result<()>;
}
impl Drop for Buffer {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { finish(self) }
    }
}
impl Record {
    #[inline(never)]
    fn writer(&mut self) -> &mut Buffer {
        unsafe { prepare(self) }
    }
}
impl Buffer {
    #[inline(never)]
    fn flush_buf(&mut self) -> std::io::Result<()> {
        unsafe { flush(self) }
    }
}
impl Drop for Record {
    #[inline(always)]
    fn drop(&mut self) {
        if let Err(e) = self.writer().flush_buf() {
            drop(e)
        }
    }
}
#[unsafe(no_mangle)]
static DROP: unsafe fn(*mut Option<Window>) = std::ptr::drop_in_place;
#[unsafe(no_mangle)]
static BUF: unsafe fn(*mut Option<Buffer>) = std::ptr::drop_in_place;
#[unsafe(no_mangle)]
static ERR: unsafe fn(*mut std::io::Error) = std::ptr::drop_in_place;
const _: () = {
    assert!(size_of::<Option<Window>>() == 176);
    assert!(std::mem::offset_of!(Window, writer) == 72);
    assert!(std::mem::offset_of!(Record, buffer) == 24);
    assert!(std::mem::offset_of!(Buffer, file) == 28);
};
