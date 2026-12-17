use std::ptr::NonNull;

pub trait UniqueErrTrait: Send {}

#[repr(C)]
pub struct ResetPart {
    pub flag: usize,
    pub pad0: [u64; 4],
    pub ptr1: NonNull<u64>,
    pub len1: usize,
    pub pad1: [u64; 8],
    pub ptr2: NonNull<u64>,
    pub len2: usize,
    pub pad2: [u64; 4],
}

impl Drop for ResetPart {
    #[inline(always)]
    fn drop(&mut self) {
        if self.flag != 0 {
            self.ptr1 = NonNull::dangling();
            self.len1 = 0;
            self.ptr2 = NonNull::dangling();
            self.len2 = 0;
        }
    }
}

#[repr(u8)]
pub enum Err3 {
    A,
    B,
    C(Box<dyn UniqueErrTrait>),
}

#[repr(C)]
pub struct Drop188Struct {
    pub part: ResetPart,
    pub err: Err3,
}

pub unsafe fn drop_188(p: *mut Drop188Struct) {
    std::ptr::drop_in_place(p)
}
