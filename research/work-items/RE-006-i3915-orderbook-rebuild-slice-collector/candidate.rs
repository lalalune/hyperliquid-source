// MIT. Independently authored from #115 static instruction observations.
// Valid, exclusively owned descriptors only. External helpers remain contracts.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Key(pub [u64; 4]);
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Row(pub [u64; 14]);
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Iter {
    pub allocation: *mut Key,
    pub cursor: *mut Key,
    pub capacity: usize,
    pub end: *mut Key,
    pub context: [usize; 6],
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Output {
    pub capacity: usize,
    pub pointer: *mut Row,
    pub len: usize,
}
#[cfg(not(test))]
extern "C-unwind" {
    fn slice(out: *mut Row, context: *mut *mut [usize; 6], key: *const Key);
    fn allocation_error(align: usize, bytes: usize) -> !;
    fn grow(out: *mut Output, len: usize, additional: usize, align: usize, size: usize);
}
#[cfg(not(test))]
extern "C" {
    fn allocate(bytes: usize) -> *mut Row;
    fn release(pointer: *mut u8, bytes: usize, flags: usize);
}
struct InputGuard(*mut Iter);
impl Drop for InputGuard {
    fn drop(&mut self) {
        unsafe {
            let it = &*self.0;
            if it.capacity != 0 {
                release(it.allocation.cast(), it.capacity * 32, 0);
            }
        }
    }
}
struct OutputGuard(Output);
impl Drop for OutputGuard {
    fn drop(&mut self) {
        unsafe {
            if self.0.capacity != 0 {
                release(self.0.pointer.cast(), self.0.capacity * 112, 0);
            }
        }
    }
}
unsafe fn next(it: *mut Iter) -> Row {
    let key = (*it).cursor.read();
    (*it).cursor = (*it).cursor.add(1);
    let mut context = &mut (*it).context as *mut [usize; 6];
    let mut row = core::mem::MaybeUninit::uninit();
    slice(row.as_mut_ptr(), &mut context, &key);
    row.assume_init()
}
#[no_mangle]
pub unsafe extern "C-unwind" fn collect(out: *mut Output, it: *mut Iter) -> *mut Output {
    let input = InputGuard(it);
    let first = loop {
        if (*it).cursor == (*it).end {
            out.write(Output {
                capacity: 0,
                pointer: 8usize as *mut Row,
                len: 0,
            });
            drop(input);
            return out;
        }
        let row = next(it);
        if row.0[0] != 2 {
            break row;
        }
    };
    let pointer = allocate(448);
    if pointer.is_null() {
        allocation_error(8, 448);
    }
    pointer.write(first);
    let mut result = OutputGuard(Output {
        capacity: 4,
        pointer,
        len: 1,
    });
    // Move the owned iterator only after the first result is published.
    let mut local = *it;
    core::mem::forget(input);
    let input = InputGuard(&mut local);
    while local.cursor != local.end {
        let row = next(&mut local);
        if row.0[0] == 2 {
            continue;
        }
        if result.0.len == result.0.capacity {
            grow(&mut result.0, result.0.len, 1, 8, 112);
        }
        result.0.pointer.add(result.0.len).write(row);
        result.0.len += 1;
    }
    drop(input);
    out.write(result.0);
    core::mem::forget(result);
    out
}
#[cfg(test)]
include!("tests.rs");
