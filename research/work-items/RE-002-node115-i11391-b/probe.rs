// SPDX-License-Identifier: MIT
#![no_std]
extern crate alloc;
use alloc::vec::Vec;
use core::mem::ManuallyDrop;

pub trait Space {
    fn remaining(&self) -> usize;
    fn used(&self) -> usize;
    fn available(&self) -> bool {
        self.remaining() != 0
    }
}

impl Space for ManuallyDrop<Vec<u8>> {
    fn remaining(&self) -> usize {
        isize::MAX as usize - self.len()
    }
    fn used(&self) -> usize {
        self.len()
    }
}

#[export_name = env!("ROOT")]
pub fn view(v: &ManuallyDrop<Vec<u8>>) -> &dyn Space {
    v
}
