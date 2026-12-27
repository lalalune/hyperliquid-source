#![no_std]
use core::fmt::{self, Display, Formatter};

trait Expected {
    fn render(&self, f: &mut Formatter<'_>) -> fmt::Result;
}
impl Expected for &str {
    fn render(&self, f: &mut Formatter<'_>) -> fmt::Result {
        fmt::Write::write_str(f, self)
    }
}
impl Display for dyn Expected + '_ {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        self.render(f)
    }
}

extern "Rust" {
    fn report(out: *mut u8, args: fmt::Arguments<'_>);
}
#[inline(never)]
fn custom(out: *mut u8, args: fmt::Arguments<'_>) {
    unsafe { report(out, args) }
}
#[no_mangle]
pub fn invalid_length(out: *mut u8) {
    let length = 0usize;
    let expected: &dyn Expected = &"struct AlertConfig with 1 element";
    custom(out, format_args!("invalid length {}, expected {}", length, expected))
}

pub fn other(out: *mut u8, args: fmt::Arguments<'_>) {
    custom(out, args)
}

// Compare the terminal slot independently of core's opaque Formatter layout.
#[no_mangle]
pub fn forward(text: &&str, writer: &mut &mut dyn fmt::Write) -> fmt::Result {
    writer.write_str(text)
}
