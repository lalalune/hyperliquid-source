#[allow(dead_code)]
#[path = "groups.rs"]
mod model;
use model::{Error, Node, Visit, group};
type ResultCode = Result<(), Error>;

#[repr(transparent)]
struct Field<T, const ID: usize>(T);
#[cfg(not(test))]
unsafe extern "Rust" {
    safe fn apply(id: usize, field: *const (), out: &mut Node) -> ResultCode;
    safe fn init(id: usize, field: *const ()) -> Node;
}
impl<T, const ID: usize> Visit for Field<T, ID> {
    fn visit(&self, out: &mut Node) -> ResultCode {
        apply(ID, (&raw const *self).cast(), out)
    }
    fn children(&self) -> Node {
        init(ID, (&raw const *self).cast())
    }
}

#[repr(transparent)]
struct Owned<T, const ID: usize>(T);
#[cfg(not(test))]
unsafe extern "Rust" {
    safe fn release(id: usize, field: *mut ());
}
impl<T, const ID: usize> Drop for Owned<T, ID> {
    fn drop(&mut self) {
        #[cfg(not(test))]
        release(ID, (&raw mut *self).cast())
    }
}
#[cfg(small_payload)]
mod variant {
    use super::*;
    #[repr(C)]
    pub struct Ten(
        Field<[u64; 2], 1>,
        Field<[u64; 2], 1>,
        Field<Owned<[u64; 23], 2>, 2>,
        Field<[u32; 2], 3>,
        Field<u64, 4>,
        Field<u64, 4>,
        Field<u64, 5>,
        Field<[u8; 20], 6>,
        Field<u8, 7>,
        Field<u8, 8>,
    );
    #[unsafe(no_mangle)]
    pub fn ten(s: &Ten, o: &mut Node) -> ResultCode {
        group(
            o,
            [
                &[&s.0],
                &[&s.1],
                &[&s.8],
                &[&s.4],
                &[&s.5],
                &[&s.3],
                &[&s.7],
                &[&s.9],
                &[&s.2],
                &[&s.6],
            ],
        )
    }
    #[repr(C)]
    pub struct Wide(
        Field<Owned<[u64; 872], 11>, 11>,
        Field<Owned<[u64; 111], 12>, 12>,
        Field<[u64; 2], 13>,
        Field<Owned<[u64; 118], 14>, 14>,
        Field<Owned<[u64; 118], 14>, 14>,
        Field<Owned<[u64; 3], 15>, 15>,
        Field<Owned<[u64; 3], 16>, 16>,
        Field<Owned<[u64; 4], 17>, 17>,
        Field<Owned<[u64; 4], 18>, 18>,
        Field<Owned<[u64; 3], 19>, 19>,
        Field<[u64; 4], 20>,
        [Field<u8, 7>; 4],
    );
    #[unsafe(no_mangle)]
    pub fn wide(s: &Wide, o: &mut Node) -> ResultCode {
        group(
            o,
            [
                &[&s.0],
                &[&s.1],
                &[&s.3],
                &[&s.4],
                &[&s.11[0]],
                &[&s.5],
                &[&s.6],
                &[&s.11[1]],
                &[&s.9],
                &[&s.8],
                &[&s.11[2]],
                &[&s.10],
                &[&s.7],
                &[&s.2],
                &[&s.11[3]],
            ],
        )
    }
}
#[cfg(not(small_payload))]
mod variant {
    use super::*;
    #[repr(C)]
    pub struct Ten {
        last: Field<[u64; 2], 10>,
        nine: Field<u64, 23>,
        a: [Field<u64, 2>; 3],
        b: [Field<u64, 5>; 2],
        seven: Field<[u64; 8], 7>,
        eight: Field<[u64; 4], 8>,
        first: Field<[u32; 3], 1>,
    }
    #[unsafe(no_mangle)]
    pub fn ten(s: &Ten, o: &mut Node) -> ResultCode {
        group(
            o,
            [
                &[&s.first],
                &[&s.a[0]],
                &[&s.a[1]],
                &[&s.a[2]],
                &[&s.b[0]],
                &[&s.b[1]],
                &[&s.seven],
                &[&s.eight],
                &[&s.nine],
                &[&s.last],
            ],
        )
    }
    #[repr(C)]
    pub struct Wide {
        f12: Field<Owned<[u64; 11], 12>, 12>,
        f9: Field<Owned<[u64; 6], 9>, 9>,
        f21: Field<Owned<[u64; 4], 21>, 21>,
        f13: Field<[u64; 2], 13>,
        d: [Field<[u64; 2], 14>; 4],
        f16: Field<[u64; 3], 16>,
        a: [Field<u64, 4>; 2],
        f7: Field<u64, 17>,
        f8: Field<u64, 18>,
        c: [Field<u64, 19>; 2],
        f20: Field<u64, 20>,
        z: [Field<u8, 22>; 6],
    }
    #[unsafe(no_mangle)]
    pub fn wide(s: &Wide, o: &mut Node) -> ResultCode {
        group(
            o,
            [
                &[&s.z[0]],
                &[&s.z[1]],
                &[&s.z[2]],
                &[&s.z[3]],
                &[&s.a[0]],
                &[&s.a[1]],
                &[&s.z[4]],
                &[&s.f7],
                &[&s.f8],
                &[&s.f9],
                &[&s.c[0]],
                &[&s.c[1]],
                &[&s.f12],
                &[&s.f13],
                &[&s.d[0]],
                &[&s.d[1]],
                &[&s.f16],
                &[&s.d[2]],
                &[&s.d[3]],
                &[&s.z[5]],
                &[&s.f20],
                &[&s.f21],
            ],
        )
    }
}

#[cfg(test)]
use controls::{apply, init};

#[cfg(test)]
mod controls {
    use super::*;
    use std::cell::{Cell, RefCell};
    thread_local! {
        static CALLS:RefCell<Vec<(usize,usize,bool)>>=RefCell::new(vec![]);
        static FAIL:Cell<usize>=Cell::new(usize::MAX);
    }
    pub fn init(id: usize, field: *const ()) -> Node {
        CALLS.with_borrow_mut(|xs| xs.push((id, field.addr(), true)));
        Node::Children(vec![])
    }
    pub fn apply(id: usize, field: *const (), _: &mut Node) -> ResultCode {
        CALLS.with_borrow_mut(|xs| {
            xs.push((id, field.addr(), false));
            if xs.len() == FAIL.get() {
                Err(Error::Unseen0)
            } else {
                Ok(())
            }
        })
    }
    fn check<T>(
        value: &T,
        size: usize,
        f: fn(&T, &mut Node) -> ResultCode,
        order: &[(usize, usize)],
    ) {
        assert_eq!((size_of::<T>(), align_of::<T>()), (size, 8));
        let address = std::ptr::from_ref(value).addr();
        let output = |n: usize| Node::Children((0..n).map(|_| None).collect());
        let n = order.len();
        for count in [0, n - 1, n + 1] {
            assert_eq!(f(value, &mut output(count)), Err(Error::ChildCount));
        }
        assert!(CALLS.take().is_empty());
        let expected: Vec<_> = order
            .iter()
            .flat_map(|&(id, k)| [(id, address + k, true), (id, address + k, false)])
            .collect();
        let mut out = output(n);
        assert_eq!(f(value, &mut out), Ok(()));
        assert_eq!(CALLS.take(), expected);
        assert_eq!(f(value, &mut out), Ok(()));
        assert_eq!(
            CALLS.take(),
            expected
                .iter()
                .skip(1)
                .step_by(2)
                .copied()
                .collect::<Vec<_>>()
        );
        for k in [1, n / 2, n] {
            FAIL.set(k * 2);
            assert_eq!(f(value, &mut output(n)), Err(Error::Unseen0));
            assert_eq!(CALLS.take(), expected[..k * 2]);
        }
        FAIL.set(usize::MAX);
    }

    #[test]
    fn offsets_and_short_circuit() {
        use variant::*;
        // Both test layouts contain only integers, arrays and transparent wrappers.
        // Their test-only drop implementations accept zero and perform no action.
        let (a, b): (Ten, Wide) = unsafe { std::mem::zeroed() };
        #[cfg(small_payload)]
        {
            check(
                &a,
                272,
                ten,
                &[
                    (1, 0),
                    (1, 16),
                    (7, 268),
                    (4, 224),
                    (4, 232),
                    (3, 216),
                    (6, 248),
                    (8, 269),
                    (2, 32),
                    (5, 240),
                ],
            );
            check(
                &b,
                9944,
                wide,
                &[
                    (11, 0),
                    (12, 0x1b40),
                    (14, 0x1ec8),
                    (14, 0x2278),
                    (7, 0x26d0),
                    (15, 0x2628),
                    (16, 0x2640),
                    (7, 0x26d1),
                    (19, 0x2698),
                    (18, 0x2678),
                    (7, 0x26d2),
                    (20, 0x26b0),
                    (17, 0x2658),
                    (13, 0x1eb8),
                    (7, 0x26d3),
                ],
            );
        }
        #[cfg(not(small_payload))]
        {
            check(
                &a,
                176,
                ten,
                &[
                    (1, 160),
                    (2, 24),
                    (2, 32),
                    (2, 40),
                    (5, 48),
                    (5, 56),
                    (7, 64),
                    (8, 128),
                    (23, 16),
                    (10, 0),
                ],
            );
            check(
                &b,
                336,
                wide,
                &[
                    (22, 328),
                    (22, 329),
                    (22, 330),
                    (22, 331),
                    (4, 272),
                    (4, 280),
                    (22, 332),
                    (17, 288),
                    (18, 296),
                    (9, 88),
                    (19, 304),
                    (19, 312),
                    (12, 0),
                    (13, 168),
                    (14, 184),
                    (14, 200),
                    (16, 248),
                    (14, 216),
                    (14, 232),
                    (22, 333),
                    (20, 320),
                    (21, 136),
                ],
            );
        }
    }
}
