//! Other users of the shared drop glue, in their own codegen unit.
pub fn rename_quiet(a: &str, b: &str) -> bool {
    match std::fs::rename(a, b) {
        Ok(()) => true,
        Err(e) => {
            if e.kind() == std::io::ErrorKind::NotFound {
                println!("missing {a}");
            }
            false
        }
    }
}
pub fn set_quiet(a: &str) -> Option<String> {
    match std::fs::read_to_string(a) {
        Ok(s) => Some(s),
        Err(e) => {
            println!("{a} {e}");
            None
        }
    }
}
