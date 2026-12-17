#![forbid(unsafe_code)]

#[repr(C)]
pub struct VTable {
    pub f0: fn(),
    pub f1: fn(),
    pub f2: fn(),
    pub f3: fn(),
    pub drop_fn: fn(&mut [u64; 16], u64, u64),
}

#[repr(C)]
pub struct Big192 {
    pub head: [u64; 5],
    pub vt: Option<&'static VTable>,
    pub a: u64,
    pub b: u64,
    pub payload: [u64; 16],
}
impl Drop for Big192 {
    #[inline]
    fn drop(&mut self) {
        if let Some(vt) = self.vt {
            (vt.drop_fn)(&mut self.payload, self.a, self.b);
        }
    }
}

#[inline(never)]
pub fn push_big192(v: &mut Vec<Big192>, item: Big192) {
    v.push(item);
}

#[derive(Debug)]
pub struct F0(pub u64);
#[derive(Debug)]
pub struct F1(pub u64);
#[derive(Debug)]
pub struct F2(pub u64);

#[derive(Debug)]
pub struct Overflow(pub F0, pub F1, pub F2);
