//! Stand-in for the node #115 foundation crate (src/node115-base/src/file_read.rs).
//! The two readers are copied from that file. The second reader and the address-taken
//! io::Error glue keep anyhow::__private::format_err and drop_in_place::<io::Error>
//! generic (no constant or argument promotion), as in #115.

/// Read arbitrary bytes. Its error closure is 0x15022a0.
pub fn read_file_to_bytes(path: &str) -> anyhow::Result<Vec<u8>> {
    std::fs::read(path).map_err(|error| anyhow::anyhow!("read_file_to_bytes {path}: {error}"))
}

/// Read the UTF-8 file and return it without surrounding whitespace (0x1502320).
pub fn read_file_to_string(path: &str) -> anyhow::Result<String> {
    let text = std::fs::read_to_string(path)
        .map_err(|error| anyhow::anyhow!("read_file_to_string {path}: {error}"))?;
    Ok(text.trim().to_owned())
}

/// Keeps drop_in_place::<std::io::Error> address-taken in this crate.
#[inline(never)]
pub fn io_error_glue() -> *const () {
    std::ptr::drop_in_place::<std::io::Error> as *const ()
}
