// MIT. Adapted from RE-007-node115-dex-registry-logic-byte-matches/main.rs.
#![cfg_attr(not(test), no_main)]
#![allow(dead_code)]
mod result;
use result::LookupResult;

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
#[repr(u16)]
#[derive(Debug)]
enum Error {
    Pad([u128; 6]) = 0,
    Unknown = 0x156,
    Success = 0x1a2,
}

extern "Rust" {
    fn foreign_dispose(result: *mut u8);
}
impl Drop for Error {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { foreign_dispose((self as *mut Error).cast()) }
    }
}

#[no_mangle]
#[inline(never)]
/// The input must point to a live registry for the whole call.
pub unsafe fn lookup(registry: *const u8, name: &str) -> LookupResult {
    let registry = &*registry.cast::<Vec<House>>();
    if name.is_empty() {
        return LookupResult::Found(
            std::ptr::from_ref(registry.first().ok_or(Error::Unknown).unwrap()).cast(),
        );
    }
    for row in registry {
        if 0i64.overflowing_sub(row.kind).1 {
            continue;
        }
        if row.schema.name == name {
            return LookupResult::Found(std::ptr::from_ref(row).cast());
        }
    }
    LookupResult::Unknown
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[no_mangle]
    fn foreign_dispose(_: *mut u8) {}

    fn house(name: &str, kind: i64) -> House {
        House {
            prefix: [0; 0x378],
            kind,
            gap: [0; 0x120],
            schema: Box::new(Schema { name: name.into() }),
            suffix: [0; 0x68],
        }
    }

    #[test]
    fn layout_and_selection() {
        assert_eq!(size_of::<House>(), 0x510);
        assert_eq!(offset_of!(House, kind), 0x378);
        assert_eq!(offset_of!(House, schema), 0x4a0);
        assert_eq!(size_of::<LookupResult>(), 112);
        let rows = vec![
            house("skip", i64::MIN),
            house("a", 0),
            house("a", 1),
            house("é", -1),
        ];
        for (name, index) in [
            ("", Some(0)),
            ("skip", None),
            ("a", Some(1)),
            ("A", None),
            ("é", Some(3)),
        ] {
            let result = unsafe { lookup(std::ptr::from_ref(&rows).cast(), name) };
            match result {
                LookupResult::Found(p) => {
                    assert_eq!(p, std::ptr::from_ref(&rows[index.unwrap()]).cast())
                }
                LookupResult::Unknown => assert_eq!(index, None),
                _ => panic!(),
            }
        }
    }

    #[test]
    #[should_panic]
    fn empty_registry_and_empty_name() {
        let rows = Vec::<House>::new();
        unsafe {
            lookup(std::ptr::from_ref(&rows).cast(), "");
        }
    }
}
