//! Target-grounded boundary and adversarial tests for node #115
//! owned CString conversion (`RE-012-owned-cstring-115`, `#3906`).

use node115_owned_cstring::{Error, convert};

#[test]
fn appends_nul_for_empty_and_clean_slices() {
    assert_eq!(convert(b""), Ok(vec![0]));
    assert_eq!(convert(b"hl-node"), Ok(b"hl-node\0".to_vec()));
    assert_eq!(convert(&[0xff, 0x01, 0x80]), Ok(vec![0xff, 0x01, 0x80, 0x00]));
}

#[test]
fn rejects_first_interior_nul_returning_exact_unmodified_bytes() {
    assert_eq!(
        convert(b"\0"),
        Err(Error::InteriorNul {
            position: 0,
            bytes: vec![0],
        })
    );
    assert_eq!(
        convert(b"abc\0def\0"),
        Err(Error::InteriorNul {
            position: 3,
            bytes: b"abc\0def\0".to_vec(),
        })
    );
    assert_eq!(
        convert(b"tail\0"),
        Err(Error::InteriorNul {
            position: 4,
            bytes: b"tail\0".to_vec(),
        })
    );
}
