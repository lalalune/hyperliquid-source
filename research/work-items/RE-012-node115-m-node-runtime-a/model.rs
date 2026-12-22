// SPDX-License-Identifier: MIT
use std::{io, mem::ManuallyDrop};
#[repr(u16)]
pub enum Outcome<T> {
    Empty,
    Ready,
    Closed,
    Failed(T),
}
#[repr(C)]
pub struct Layer<T> {
    child: ManuallyDrop<T>,
    tag: u8,
}
// Only suspended layers own an initialized child for destruction.
impl<T> Drop for Layer<T> {
    fn drop(&mut self) {
        if self.tag == 3 {
            unsafe { ManuallyDrop::drop(&mut self.child) }
        }
    }
}
#[repr(C)]
pub struct Inner<T> {
    prefix: [u64; 12],
    result: Outcome<T>,
    rest: [u64; 2],
}
#[unsafe(no_mangle)]
/// # Safety
/// The pointer must be valid for a single drop of a live model frame.
pub unsafe fn dispose(x: *mut Layer<Layer<Inner<io::Error>>>) {
    unsafe { std::ptr::drop_in_place(x) }
}
#[unsafe(no_mangle)]
pub static ERROR_DROP: unsafe fn(*mut io::Error) = std::ptr::drop_in_place;

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    struct Count<'a>(&'a Cell<u32>);
    impl Drop for Count<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }
    fn layer<T>(child: T, tag: u8) -> Layer<T> {
        Layer {
            child: ManuallyDrop::new(child),
            tag,
        }
    }
    #[test]
    fn ownership() {
        for outer in 0..=4 {
            for inner in 0..=4 {
                for state in 0..4 {
                    let drops = Cell::new(0);
                    let result = match state {
                        0 => Outcome::Empty,
                        1 => Outcome::Ready,
                        2 => Outcome::Closed,
                        _ => Outcome::Failed(Count(&drops)),
                    };
                    let frame = Inner {
                        prefix: [0; 12],
                        result,
                        rest: [0; 2],
                    };
                    drop(layer(layer(frame, inner), outer));
                    assert_eq!(drops.get(), u32::from((outer, inner, state) == (3, 3, 3)));
                }
            }
        }
    }
}
