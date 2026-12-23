// Independent ABI probe for the #115 iterator construction boundary.
use std::ptr::NonNull;
type Handle = *mut u8;

extern "C" {
    fn rocksdb_readoptions_create() -> Handle;
    fn rocksdb_readoptions_destroy(p: Handle);
    fn rocksdb_create_iterator(db: Handle, options: Handle) -> Handle;
    fn rocksdb_iter_seek_to_first(it: Handle);
    fn rocksdb_iter_seek_to_last(it: Handle);
    fn rocksdb_iter_seek(it: Handle, key: *const u8, len: usize);
    fn rocksdb_iter_seek_for_prev(it: Handle, key: *const u8, len: usize);
}

pub struct Options {
    lower: Option<Vec<u8>>,
    upper: Option<Vec<u8>>,
    native: Handle,
}

impl Drop for Options {
    fn drop(&mut self) {
        unsafe { rocksdb_readoptions_destroy(self.native) }
    }
}

#[repr(C)]
pub struct Owner {
    prefix: [usize; 6],
    db: Handle,
}

pub enum Mode<'a> {
    Start,
    End,
    From(&'a [u8], Direction),
}

pub enum Direction {
    Forward,
    Reverse,
}

pub struct Cursor {
    options: Options,
    iterator: NonNull<u8>,
    direction: Direction,
    done: bool,
}

// For object comparison only. Requires valid native handles and FFI contracts.
#[no_mangle]
pub unsafe fn construct(owner: &Owner, mode: Mode) -> Cursor {
    let native = rocksdb_readoptions_create();
    let it = rocksdb_create_iterator(owner.db, native);
    let options = Options {
        lower: None,
        upper: None,
        native,
    };
    let iterator = NonNull::new(it).unwrap();
    let direction = match mode {
        Mode::Start => {
            rocksdb_iter_seek_to_first(it);
            Direction::Forward
        }
        Mode::End => {
            rocksdb_iter_seek_to_last(it);
            Direction::Reverse
        }
        Mode::From(key, d) if matches!(d, Direction::Reverse) => {
            rocksdb_iter_seek_for_prev(it, key.as_ptr(), key.len());
            Direction::Reverse
        }
        Mode::From(key, _) => {
            rocksdb_iter_seek(it, key.as_ptr(), key.len());
            Direction::Forward
        }
    };
    Cursor {
        options,
        iterator,
        direction,
        done: false,
    }
}
