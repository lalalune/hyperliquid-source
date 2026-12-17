extern crate log_mdc;
use std::io::{Result, Write};
#[no_mangle]
pub fn render(key: &String, default: &String, w: &mut dyn Write) -> Result<()> {
    log_mdc::get(key, |v| write!(w, "{}", v.unwrap_or(default)))
}
