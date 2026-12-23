// Compile the unmodified http 0.2.12 status module from the locked archive.
pub mod status;

#[no_mangle]
pub fn digits(code: &status::StatusCode) -> &str {
    code.as_str()
}
