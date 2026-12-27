// SPDX-License-Identifier: MIT
#![no_std]
use core::fmt::{Arguments, Display, Formatter, Result, Write};

// Local model of the single Expected method used by invalid_length.
trait Expected {
    fn describe(&self, dst: &mut Formatter<'_>) -> Result;
}

impl Expected for &str {
    fn describe(&self, dst: &mut Formatter<'_>) -> Result {
        Write::write_str(dst, self)
    }
}

impl Display for dyn Expected + '_ {
    fn fmt(&self, dst: &mut Formatter<'_>) -> Result {
        self.describe(dst)
    }
}

// Compile-only boundary. The report implementation is intentionally absent.
extern "Rust" {
    fn report(output: *mut u8, message: Arguments<'_>);
}

#[inline(never)]
unsafe fn custom(output: *mut u8, message: Arguments<'_>) {
    report(output, message)
}

// Keep custom generic across messages during whole-program optimization.
#[no_mangle]
pub unsafe fn forward(output: *mut u8, message: Arguments<'_>) {
    custom(output, message)
}

#[no_mangle]
pub unsafe fn invalid_length(output: *mut u8) {
    let observed = 0usize;
    let expected: &dyn Expected = &"struct AlertConfig with 1 element";
    custom(output, format_args!("invalid length {observed}, expected {expected}"))
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}
