// MIT. Isolated code-generation probe for the RocksDB 0.21 path boundary.
use std::{ffi::CString, path::Path};

#[unsafe(no_mangle)]
pub fn path_probe(path: &Path) -> Result<CString, String> {
    CString::new(path.to_string_lossy().as_bytes())
        .map_err(|e| format!("Failed to convert path to CString: {e}"))
}

#[cfg(test)]
#[test]
fn lossy_offsets() {
    use node115_command_construction_cstring::{convert, Error};
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
    for raw in [b"".as_slice(), b"\xffx", b"\xff\0x\0", b"0123456789abcdef\0"] {
        let path = Path::new(OsStr::from_bytes(raw));
        let input = path.to_string_lossy();
        match convert(input.as_bytes()) {
            Ok(bytes) => assert_eq!(path_probe(path).unwrap().as_bytes_with_nul(), bytes),
            Err(Error::InteriorNul { position, bytes }) => {
                assert_eq!(bytes, input.as_bytes());
                assert_eq!(position, if raw[0] == 0xff { 3 } else { 16 });
                assert_eq!(path_probe(path).unwrap_err(),
                    format!("Failed to convert path to CString: nul byte found in provided data at position: {position}"));
            }
            Err(Error::Allocation) => panic!("unexpected allocation failure"),
        }
    }
}
