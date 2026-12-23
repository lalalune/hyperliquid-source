// SPDX-License-Identifier: MIT
// Adapted from RE-010-i3924-label-collision/houses.rs.
// The two unwrap coordinates below are constrained by #115 Locations.
// Empty names select the first entry regardless of its kind.
type Rows = Vec<House>;

#[inline(always)]
fn first(rows: &Rows) -> &House {
    let candidate = rows.first().ok_or(Error::E342);
    // Eager ok_or constructs the error on either path.
    let default = candidate.unwrap();
    default
}
#[inline(always)]
fn first_mut(rows: &mut Rows) -> &mut House {
    let candidate = rows.first_mut().ok_or(Error::E342);
    let default_mut = candidate.unwrap();
    default_mut
}

#[no_mangle]
#[inline(never)]
pub fn lookup<'a>(registry: &'a Rows, name: &str) -> Result<&'a House, Error> {
    if name.is_empty() {
        return Ok(first(registry));
    }
    for row in registry {
        if !0i64.overflowing_sub(row.kind).1 && row.schema.name == name {
            return Ok(row);
        }
    }
    Err(Error::E342)
}

#[no_mangle]
#[inline(never)]
pub fn lookup_mut<'a>(registry: &'a mut Rows, name: &str) -> Result<&'a mut House, Error> {
    if name.is_empty() {
        return Ok(first_mut(registry));
    }
    for row in registry {
        if !0i64.overflowing_sub(row.kind).1 && row.schema.name == name {
            return Ok(row);
        }
    }
    Err(Error::E342)
}

#[repr(C)]
pub struct Schema {
    pub name: String,
}
#[repr(C)]
pub struct House {
    prefix: [u8; 0x378],
    kind: i64,
    gap: [u8; 0x120],
    schema: Box<Schema>,
    suffix: [u8; 0x68],
}
use std::fmt;
#[cfg(not(test))]
extern "Rust" {
    fn render(error: &Error, f: &mut fmt::Formatter<'_>) -> fmt::Result;
}
impl fmt::Display for Error {
    #[inline(always)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        unsafe { render(self, f) }
    }
}
impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")
    }
}
const _: () = assert!(std::mem::size_of::<Error>() == 112 && std::mem::align_of::<Error>() == 16);

#[cfg(test)]
unsafe fn render(error: &Error, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    assert!(matches!(error, Error::E342));
    f.write_str("Invalid perp DEX")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    fn row(name: &str, kind: i64) -> House {
        House {
            prefix: [0; 0x378],
            kind,
            gap: [0; 0x120],
            schema: Box::new(Schema { name: name.into() }),
            suffix: [0; 0x68],
        }
    }

    #[test]
    fn projected_layout() {
        assert_eq!(size_of::<House>(), 0x510);
        assert_eq!(offset_of!(House, kind), 0x378);
        assert_eq!(offset_of!(House, schema), 0x4a0);
        assert_eq!(size_of::<Result<&House, Error>>(), 112);
        assert_eq!(size_of::<Result<&mut House, Error>>(), 112);
        assert_eq!(format!("{:?}", Error::E342), "Invalid perp DEX");
    }

    #[test]
    fn lookup_boundaries() {
        let mut rows = vec![
            row("skip", i64::MIN),
            row("a", i64::MIN + 1),
            row("a", 1),
            row("é", -1),
        ];
        for (name, wanted) in [("", 0), ("a", 1), ("é", 3)] {
            let ptr = std::ptr::from_ref(&rows[wanted]);
            assert_eq!(std::ptr::from_ref(lookup(&rows, name).unwrap()), ptr);
            assert_eq!(
                std::ptr::from_ref(lookup_mut(&mut rows, name).unwrap()),
                ptr
            );
        }
        for name in ["skip", "A", "a\0", "e"] {
            assert!(matches!(lookup(&rows, name), Err(Error::E342)));
            assert!(matches!(lookup_mut(&mut rows, name), Err(Error::E342)));
        }
        lookup_mut(&mut rows, "a").unwrap().kind = i64::MIN;
        assert_eq!(lookup(&rows, "a").unwrap().kind, 1);
        assert!(matches!(lookup(&vec![], "x"), Err(Error::E342)));
    }

    #[test]
    #[should_panic(expected = "Invalid perp DEX")]
    fn missing_default() {
        let _ = lookup(&vec![], "");
    }

    #[test]
    #[should_panic(expected = "Invalid perp DEX")]
    fn missing_mut_default() {
        let _ = lookup_mut(&mut vec![], "");
    }
}
