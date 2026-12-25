use db::{
    family::{FamilyDescriptor, OpenFailure, PreparedFamilies},
    resources::RetainedOptions,
};
use std::{
    cell::Cell,
    ffi::CStr,
    io::{Read, Write},
};
struct Error<'a>(&'a CStr, &'a Cell<u8>);
impl AsRef<CStr> for Error<'_> {
    fn as_ref(&self) -> &CStr {
        assert_eq!(self.1.replace(1), 0);
        self.0
    }
}
impl Drop for Error<'_> {
    fn drop(&mut self) {
        assert_eq!(self.1.replace(2), 1);
    }
}
fn main() {
    let mut data = Vec::new();
    std::io::stdin().read_to_end(&mut data).unwrap();
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    for input in data.chunks_exact(5) {
        for named in [false, true] {
            let state = Cell::new(0);
            let fail = || Err(Error(CStr::from_bytes_until_nul(input).unwrap(), &state));
            let descriptors = if named {
                vec![FamilyDescriptor {
                    retained: RetainedOptions::<(), ()> {
                        environment: None,
                        primary_cache: None,
                        block: None,
                    },
                    native: 7,
                    name: "default".into(),
                }]
            } else {
                vec![]
            };
            let db = PreparedFamilies {
                retained: vec![],
                descriptors,
            };
            let result = db.open_native(
                b"path",
                || {
                    assert!(!named);
                    fail()
                },
                |n, _, _, h| {
                    assert!(named);
                    assert_eq!(n, 1);
                    assert_eq!(h, [0]);
                    fail()
                },
                |id| {
                    assert_eq!(id, 7);
                    assert_eq!(state.replace(3), 2);
                },
            );
            let Err(OpenFailure::Native(s)) = result else {
                panic!()
            };
            assert_eq!(state.get(), if named { 3 } else { 2 });
            out.write_all(&[s.len() as u8]).unwrap();
            out.write_all(s.as_bytes()).unwrap();
        }
    }
}
