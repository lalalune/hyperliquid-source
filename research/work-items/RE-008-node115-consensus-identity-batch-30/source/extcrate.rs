use std::sync::Arc;

extern "Rust" {
    pub fn ext_drop(p: *mut u8);
    pub fn ext_init_12() -> [u32; 3];
}

pub struct ExtA(pub u64);

impl Drop for ExtA {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { ext_drop(&mut self.0 as *mut u64 as *mut u8) }
    }
}

pub struct ExtB(pub u64);

impl Drop for ExtB {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { ext_drop(&mut self.0 as *mut u64 as *mut u8) }
    }
}

pub fn drop_ext_arcs(a: Arc<ExtA>, b: Arc<ExtB>) {
    drop(a);
    drop(b);
}
