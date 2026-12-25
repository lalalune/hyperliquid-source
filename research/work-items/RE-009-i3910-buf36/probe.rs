#[cfg(with_jemalloc)]
mod allocator {
    include!(env!("BUF_ALLOCATOR"));
}

use std::fs::File;
use std::io::BufWriter;
#[cfg(with_flush)]
use std::io::Write;

#[unsafe(no_mangle)]
#[inline(never)]
pub fn release(w: BufWriter<File>) {
    drop(w);
}

#[cfg(with_flush)]
#[unsafe(no_mangle)]
#[inline(never)]
pub fn flush(w: &mut BufWriter<File>) -> std::io::Result<()> {
    w.flush()
}

#[cfg(generic_address)]
#[inline(never)]
pub fn observer<T>(item: T) {
    std::hint::black_box(item);
    std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(_));
}

fn main() {
    #[cfg(generic_address)]
    observer(42usize);
    #[cfg(take_address)]
    std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(_));
    std::hint::black_box(release as fn(_));
    #[cfg(with_flush)]
    std::hint::black_box(flush as fn(_) -> _);
}
