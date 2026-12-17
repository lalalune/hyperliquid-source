//! RPC handle collection, #115 VA 0x5b9cab0..0x5b9cce7.
use std::slice::Iter;

pub type Key = [u8; 32];

/// One owned handle on a hit. The lookup boundary includes tracing.
pub trait Lookup {
    type Handle;
    #[track_caller]
    fn lookup(&self, key: &Key) -> Option<Self::Handle>;
}

/// The observed iterator descriptor is consumed in one pass. Its public
/// cursor advances once. The rest of the walk uses a local copy.
#[repr(C)]
pub struct Request<'a, E> {
    pub keys: Iter<'a, Key>,
    pub env: &'a E,
    pub failed: &'a mut bool,
}

/// Stop on the first miss, retaining all earlier handles in input order.
/// Empty input and successful exhaustion leave the failure flag untouched.
#[inline(always)]
pub fn collect_prefix<E: Lookup>(req: &mut Request<'_, E>) -> Vec<E::Handle> {
    let failed = &mut *req.failed;
    let Some(first) = req.keys.next() else {
        return Vec::new();
    };
    std::iter::once(first)
        .chain(req.keys.clone())
        .map_while(|key| {
            let item = req.env.lookup(key);
            if item.is_none() {
                *failed = true;
            }
            item
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, rc::Rc};

    #[derive(Default)]
    struct Provider {
        calls: RefCell<Vec<u8>>,
        owned: Rc<()>,
    }

    impl Lookup for Provider {
        type Handle = Rc<()>;

        fn lookup(&self, key: &Key) -> Option<Self::Handle> {
            let tag = key[31];
            self.calls.borrow_mut().push(tag);
            match tag {
                0 => None,
                255 => panic!("lookup failed"),
                _ => Some(self.owned.clone()),
            }
        }
    }

    fn key(tag: u8) -> Key {
        let mut bytes = [0; 32];
        bytes[31] = tag;
        bytes
    }

    #[test]
    fn cursor_flag_order_and_reference_counts() {
        for (tags, visited, kept, miss) in [
            (&[][..], &[][..], 0, false),
            (&[0, 7], &[0], 0, true),
            (&[5], &[5], 1, false),
            (&[2, 2, 0, 9], &[2, 2, 0], 2, true),
            (&[1, 2, 3, 4], &[1, 2, 3, 4], 4, false),
            (&[1, 2, 3, 4, 5, 0, 9], &[1, 2, 3, 4, 5, 0], 5, true),
        ] {
            for initial in [false, true] {
                let env = Provider::default();
                let mut failed = initial;
                let keys: Vec<_> = tags.iter().copied().map(key).collect();
                let mut req = Request {
                    keys: keys.iter(),
                    env: &env,
                    failed: &mut failed,
                };
                let handles = collect_prefix(&mut req);
                assert_eq!(req.keys.as_slice(), &keys[usize::from(!keys.is_empty())..]);
                assert_eq!(failed, initial || miss);
                assert_eq!(env.calls.borrow().as_slice(), visited);
                assert_eq!(handles.len(), kept);
                assert_eq!(Rc::strong_count(&env.owned), kept + 1);
                drop(handles);
                assert_eq!(Rc::strong_count(&env.owned), 1);
            }
        }
    }

    #[test]
    fn unwind_after_growth_releases_every_handle() {
        let env = Provider::default();
        let keys = [1, 2, 3, 4, 5, 255, 7].map(key);
        let mut failed = false;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            collect_prefix(&mut Request {
                keys: keys.iter(),
                env: &env,
                failed: &mut failed,
            })
        }));
        assert!(result.is_err());
        assert!(!failed);
        assert_eq!(&*env.calls.borrow(), &[1, 2, 3, 4, 5, 255]);
        assert_eq!(Rc::strong_count(&env.owned), 1);
    }
}
