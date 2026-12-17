#![forbid(unsafe_code)]
use std::{any::Any, hint::black_box, ptr::drop_in_place};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Layout of the read result before the caller serializes it.
#[repr(C)]
pub struct Snapshot {
    pub scheduled_freeze: Option<u64>,
    pub hardfork: u64,
    pub initial_height: u64,
    pub height: u64,
    pub times: [[u8; 12]; 2],
}

pub enum Job {
    Empty,
    Success(Snapshot),
    Panic(Box<dyn Any + Send>),
}

fn main() {
    black_box(drop_in_place::<Job> as unsafe fn(*mut Job));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn result_storage() {
        assert_eq!(size_of::<Job>(), 64);
        assert_eq!(size_of::<Snapshot>(), 64);
        assert_eq!(offset_of!(Snapshot, initial_height), 24);
        assert_eq!(offset_of!(Snapshot, height), 32);
        assert_eq!(offset_of!(Snapshot, times), 40);
    }
}
