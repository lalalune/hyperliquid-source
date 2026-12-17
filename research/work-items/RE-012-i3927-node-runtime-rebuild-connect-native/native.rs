// Independently authored MIT native-layout cancellation candidate for #115.
#![crate_type = "rlib"]
extern "C-unwind" {
    fn error_effect(p: *mut u8);
    fn deregister_effect(p: *mut u8);
    fn release_effect(p: *mut u8);
}
extern "C" {
    fn close_effect(fd: u32);
}
#[inline(never)]
unsafe fn error(p: *mut u8) {
    error_effect(p)
}
#[inline(never)]
unsafe fn deregister(p: *mut u8) {
    deregister_effect(p)
}
#[inline(never)]
unsafe fn release(p: *mut u8) {
    release_effect(p)
}
struct Flag(*mut u8);
impl Drop for Flag {
    fn drop(&mut self) {
        unsafe { self.0.write(0) }
    }
}
struct Saved(*mut u8);
impl Drop for Saved {
    fn drop(&mut self) {
        unsafe {
            if self.0.cast::<u64>().read() != 0 {
                error(self.0)
            }
        }
    }
}
struct Release(*mut u8);
impl Drop for Release {
    fn drop(&mut self) {
        unsafe { release(self.0) }
    }
}
struct Close(*mut u8);
impl Drop for Close {
    fn drop(&mut self) {
        unsafe {
            let fd = self.0.cast::<u32>().read();
            if fd != u32::MAX {
                close_effect(fd)
            }
        }
    }
}
/// Caller supplies aligned initialized storage through +0xe8, with helper
/// contracts and active union fields established separately. No OS calls here.
#[no_mangle]
pub unsafe extern "C-unwind" fn cancel_connect_native(p: *mut u8) {
    if p.add(0xe8).read() != 3 {
        return;
    }
    match p.add(0x60).read() {
        3 => {
            let _connect = Flag(p.add(0x62));
            if p.add(0x68).cast::<u16>().read() == 3 {
                error(p.add(0x70));
            }
        }
        4 => {
            let _connect = Flag(p.add(0x62));
            let _socket = Flag(p.add(0x61));
            let _saved = Saved(p.add(0x68));
            if p.add(0xc0).read() == 3 {
                match p.add(0xbc).read() {
                    0 => close_effect(p.add(0xb8).cast::<u32>().read()),
                    3 => {
                        let _release = Release(p.add(0x90));
                        let _close = Close(p.add(0xa8));
                        deregister(p.add(0x90));
                    }
                    _ => (),
                }
            }
        }
        _ => (),
    }
}
