//! MIT, RE-010 #3924. Node #115 cancel batch projection.
//! Row and result layouts follow RE-006-i3915-client-batch-collect.
//! Comparison ends at the collector edges. No order execution.
use std::mem::MaybeUninit;
use std::vec::IntoIter;
#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Key = [u8; 20];
#[cfg(client)]
type InputId = [u8; 16];
#[cfg(not(client))]
type InputId = u64;
#[derive(Clone)]
#[repr(C)]
pub struct Request(InputId, u32);
#[repr(C)]
pub struct Action(Vec<Request>, u8);
const COUNTER: usize = if cfg!(recording) { 0x16c0 } else { 0xb50 };
const STAMP: usize = if cfg!(recording) { 0x4df8 } else { 0x4288 };
#[repr(C)]
pub struct State {
    head: [u8; 96],
    current: [u32; 3],
    gap: [u8; COUNTER - 108],
    count: u64,
    rest: [u8; STAMP - COUNTER - 8],
    saved: [u32; 3],
}
#[repr(u16)]
pub enum Error {
    Small = 0,
    Text(String),
    Opaque(Box<dyn std::any::Any + Send>) = 3,
    Long(MaybeUninit<[usize; 2]>, usize) = 0x158,
    Big([u128; 6]) = 417,
}
pub enum Id {
    Numeric(u64),
    Client([u8; 16]),
}
#[repr(C)]
pub struct Row(u32, Id);
type Item = Option<Error>;
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Kind {
    Action(u8),
    Numeric = 2,
    Client = 3,
}
#[cfg(test)]
use tests::{collection, first, second};
#[cfg(not(test))]
extern "C" {
    fn first(key: &Key) -> bool;
    fn second(key: &Key) -> bool;
}
#[cfg(not(test))]
mod collection {
    use super::*;
    extern "Rust" {
        fn item_impl(
            s: &mut State,
            kind: Kind,
            params: &(&Key, &u32, &Id, &u8),
        ) -> Result<(), Error>;
    }
    #[inline(never)]
    pub fn item(s: &mut State, kind: Kind, params: &(&Key, &u32, &Id, &u8)) -> Result<(), Error> {
        unsafe { item_impl(s, kind, params) }
    }
}
mod guard {
    use super::*;
    pub fn checked(rows: Vec<Request>) -> Result<IntoIter<Request>, Error> {
        let n = rows.len();
        // Layout hint with near-even weights in census.py.
        if n <= 10000 {
            std::hint::cold_path();
            Ok(rows.into_iter())
        } else {
            Err(Error::Long(MaybeUninit::uninit(), n))
        }
    }
}
use guard::checked;
#[no_mangle]
pub fn cancel(s: &mut State, k: &Key, action: Action) -> Result<Vec<Item>, Error> {
    let input = checked(action.0)?;
    #[cfg(client)]
    let rows = input
        .map(|Request(id, asset)| Row(asset, Id::Client(id)))
        .collect();
    #[cfg(not(client))]
    let rows = input
        .map(|Request(id, asset)| Row(asset, Id::Numeric(id)))
        .collect();
    Ok(finish(s, k, rows, action.1))
}
mod end {
    use super::*;
    pub fn finish(s: &mut State, k: &Key, rows: Vec<Row>, flag: u8) -> Vec<Item> {
        let kind = if cfg!(client) {
            Kind::Client
        } else {
            Kind::Numeric
        };
        let a = s.count;
        let b = rows.len() as u64;
        // Preserve both conditional moves seen around the tag store.
        s.count = match a.overflowing_add(b) {
            (v, false) => v,
            _ => a.saturating_add(b),
        };
        // The two predicate boundaries borrow a live key and cannot unwind.
        if unsafe { first(k) || second(k) } {
            s.saved = s.current
        }
        rows.into_iter()
            .map(|Row(asset, id)| collection::item(s, kind, &(k, &asset, &id, &flag)).err())
            .collect()
    }
}
use end::finish;
#[cfg(not(test))]
fn main() {
    std::hint::black_box(cancel as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    thread_local! {static TRACE:Cell<u8>=const{Cell::new(0)};}
    pub unsafe fn first(k: &Key) -> bool {
        TRACE.set(1);
        k[0] == 1
    }
    pub unsafe fn second(k: &Key) -> bool {
        assert_eq!(TRACE.get(), 1);
        TRACE.set(2);
        k[0] == 2
    }
    pub mod collection {
        use super::*;
        pub fn item(
            s: &mut State,
            kind: Kind,
            params: &(&Key, &u32, &Id, &u8),
        ) -> Result<(), Error> {
            let (k, asset, id, mode) = *params;
            assert_eq!(*mode, 9);
            assert_eq!(s.saved, if k[0] == 0 { [4, 5, 6] } else { [1, 2, 3] });
            match (id, kind) {
                (Id::Numeric(n), Kind::Numeric) => {
                    assert!(!cfg!(client));
                    assert_eq!(*n, *asset as u64)
                }
                (Id::Client(n), Kind::Client) => {
                    assert!(cfg!(client));
                    assert_eq!(*n, [*asset as u8; 16])
                }
                _ => panic!("wrong tag"),
            }
            if *asset == 1 {
                Err(Error::Small)
            } else {
                Ok(())
            }
        }
    }
    fn state(count: u64) -> State {
        State {
            head: [0; 96],
            current: [1, 2, 3],
            gap: [0; COUNTER - 108],
            count,
            rest: [0; STAMP - COUNTER - 8],
            saved: [4, 5, 6],
        }
    }
    fn action(n: u32) -> Action {
        Action(
            (0..n)
                .map(|i| {
                    #[cfg(client)]
                    let id = [i as u8; 16];
                    #[cfg(not(client))]
                    let id = i as u64;
                    Request(id, i)
                })
                .collect(),
            9,
        )
    }
    #[test]
    fn layouts() {
        use std::mem::{offset_of, size_of};
        assert_eq!(offset_of!(Action, 1), 24);
        assert_eq!(size_of::<Request>(), if cfg!(client) { 20 } else { 16 });
        assert_eq!(
            (
                size_of::<Row>(),
                size_of::<Item>(),
                size_of::<Result<Vec<Item>, Error>>()
            ),
            (32, 112, 112)
        );
        assert_eq!(
            (
                offset_of!(State, current),
                offset_of!(State, count),
                offset_of!(State, saved)
            ),
            (96, COUNTER, STAMP)
        );
    }
    #[test]
    fn admission() {
        for n in [0, 1, 2, 9999, 10000, 10001, 10002] {
            TRACE.set(0);
            let mut s = state(12);
            let result = cancel(&mut s, &[1; 20], action(n));
            if n > 10000 {
                assert!(matches!(result,Err(Error::Long(_,len)) if len==n as usize));
                assert_eq!((s.count, s.saved, TRACE.get()), (12, [4, 5, 6], 0));
            } else {
                let items = result.ok().unwrap();
                assert_eq!(items.len(), n as usize);
                for (idx, item) in items.iter().enumerate() {
                    assert_eq!(item.is_some(), idx == 1)
                }
                assert_eq!(
                    (s.count, s.saved, TRACE.get()),
                    (12 + n as u64, [1, 2, 3], 1)
                );
            }
        }
    }
    #[test]
    fn predicates_and_overflow() {
        for k in [0, 1, 2] {
            for n in 0..=3 {
                let mut s = state(u64::MAX - 2);
                TRACE.set(0);
                assert!(cancel(&mut s, &[k; 20], action(n)).is_ok());
                assert_eq!(TRACE.get(), if k == 1 { 1 } else { 2 });
                assert_eq!(
                    s.count,
                    if n < 2 {
                        u64::MAX - 2 + n as u64
                    } else {
                        u64::MAX
                    }
                );
                assert_eq!(s.saved, if k == 0 { [4, 5, 6] } else { [1, 2, 3] });
            }
        }
    }
}
