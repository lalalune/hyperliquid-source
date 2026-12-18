#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::any::{Any, TypeId};
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};
use std::hint::black_box;
use std::net::IpAddr;

#[derive(Default)]
pub struct IdHasher(u64);
impl Hasher for IdHasher {
    fn write(&mut self, _: &[u8]) {
        unreachable!()
    }
    fn write_u64(&mut self, v: u64) {
        self.0 = v;
    }
    fn finish(&self) -> u64 {
        self.0
    }
}
pub trait Value: Send + Sync {
    fn duplicate(&self) -> Box<dyn Value>;
    fn edit(&mut self) -> &mut dyn Any;
    fn view(&self) -> &dyn Any;
}
impl<T: Any + Clone + Send + Sync> Value for T {
    fn duplicate(&self) -> Box<dyn Value> {
        Box::new(self.clone())
    }
    fn edit(&mut self) -> &mut dyn Any {
        self
    }
    fn view(&self) -> &dyn Any {
        self
    }
}
pub type Extensions = HashMap<TypeId, Box<dyn Value>, BuildHasherDefault<IdHasher>>;
pub struct Store {
    bytes: Vec<u8>,
    rest: [String; 3],
    opaque: [u64; 2],
    release: fn(),
}
impl Drop for Store {
    #[inline(never)]
    fn drop(&mut self) {
        (self.release)()
    }
}
#[inline(never)]
fn snapshot(src: &Store) -> Store {
    Store {
        bytes: src.bytes.clone(),
        rest: src.rest.clone(),
        opaque: src.opaque,
        release: src.release,
    }
}
#[repr(align(16))]
pub enum Error {
    Payload([u8; 80]),
    Text(String),
    E2,
    E3,
    E4,
    E5,
    E6,
    E7,
    E8,
    E9,
    E10,
    E11,
    E12,
    E13,
    E14,
    E15,
    E16,
    E17,
    E18,
    E19,
    E20,
    E21,
    E22,
    E23,
    E24,
    E25,
    E26,
    E27,
    E28,
    E29,
    E30,
    E31,
    E32,
    E33,
    E34,
    E35,
    E36,
    Missing,
    Busy,
    Db(String),
}

#[inline(never)]
pub fn context(src: &Store, ext: Option<&Extensions>) -> Result<(Store, IpAddr), Error> {
    let store = snapshot(src);
    let addr = ext
        .and_then(|m| m.get(&TypeId::of::<IpAddr>()))
        .and_then(|v| (**v).view().downcast_ref::<IpAddr>())
        .copied()
        .ok_or(Error::Missing)?;
    Ok((store, addr))
}
fn main() {
    {
        let store = Store {
            bytes: vec![],
            rest: Default::default(),
            opaque: [0; 2],
            release: || {},
        };
        let e = Extensions::default();
        let _ = black_box(context(black_box(&store), black_box(Some(&e))));
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    static RELEASES: AtomicUsize = AtomicUsize::new(0);
    fn store() -> Store {
        Store {
            bytes: vec![7],
            rest: Default::default(),
            opaque: [0; 2],
            release: || {
                RELEASES.fetch_add(1, Ordering::SeqCst);
            },
        }
    }
    #[test]
    fn types_and_layout() {
        assert_eq!(std::mem::size_of::<Store>(), 120);
        assert_eq!(std::mem::size_of::<IpAddr>(), 17);
        assert_eq!(std::mem::size_of::<(Store, IpAddr)>(), 144);
        assert_eq!(std::mem::size_of::<Result<(Store, IpAddr), Error>>(), 144);
        println!(
            "IpAddr {:?}, Ipv4Addr {:?}",
            TypeId::of::<IpAddr>(),
            TypeId::of::<Ipv4Addr>()
        );
    }
    #[test]
    fn lookup_and_cleanup() {
        let src = store();
        let mut m = Extensions::default();
        let key = TypeId::of::<IpAddr>();
        assert!(matches!(context(&src, None), Err(Error::Missing)));
        assert!(matches!(context(&src, Some(&m)), Err(Error::Missing)));
        m.insert(TypeId::of::<Ipv4Addr>(), Box::new(Ipv4Addr::LOCALHOST));
        assert!(matches!(context(&src, Some(&m)), Err(Error::Missing)));
        m.insert(key, Box::new(Ipv4Addr::LOCALHOST));
        assert!(matches!(context(&src, Some(&m)), Err(Error::Missing)));
        assert_eq!(RELEASES.load(Ordering::SeqCst), 4);
        for ip in [
            IpAddr::from([192, 0, 2, 7]),
            IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]),
        ] {
            m.insert(key, Box::new(ip));
            let (copy, addr) = context(&src, Some(&m)).ok().unwrap();
            assert_eq!(addr, ip);
            assert_eq!(copy.bytes, src.bytes);
        }
        assert_eq!(RELEASES.load(Ordering::SeqCst), 6);
    }
}
