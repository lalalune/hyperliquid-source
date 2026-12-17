//! RE-006 failed replacement cleanup. Only the two wrappers are compared.
#[cfg(not(test))]
use std::hint::black_box;

#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    extern "C" {
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32);
    }
    struct Jem;
    #[global_allocator]
    static ALLOC: Jem = Jem;
    // Same alignment policy as RE-006-node115-orderbook-fde-rebuild.
    fn flags(l: Layout) -> i32 {
        if l.align() <= 16 && l.align() <= l.size() {
            0
        } else {
            l.align().trailing_zeros() as i32
        }
    }
    // SAFETY: static archive only. Requires the matching prefixed jemalloc
    // ABI at final link. Tests use the platform allocator instead.
    unsafe impl GlobalAlloc for Jem {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            _rjem_mallocx(layout.size(), flags(layout))
        }
        unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
            _rjem_sdallocx(p, layout.size(), flags(layout));
        }
    }
}

#[repr(C)]
pub struct Order {
    prefix: [u64; 6],
    children: Vec<u64>,
    gap: [u64; 2],
    legs: Option<Vec<[u64; 4]>>,
    suffix: [u64; 9],
}

type User = [u8; 20];

macro_rules! wrapper {
    ($name:ident,$tree:ident,$identity:ty) => {
        #[inline(never)]
        pub fn $tree(
            book: &mut usize,
            mut user: $identity,
            oid: u64,
            exchange: &mut usize,
            journal: &mut usize,
            reason: u8,
        ) {
            // Opaque, possibly unwinding boundary. Make the owned identity
            // writable so the callee cannot reuse its caller's input storage.
            #[cfg(not(test))]
            {
                black_box((book, &mut user, oid, exchange, journal, reason));
                if black_box(false) {
                    panic!()
                }
            }
            #[cfg(test)]
            {
                let mut id = [0; 20];
                id.copy_from_slice(user.as_ref());
                std::hint::black_box(&mut user);
                tests::observe(*book, id, oid, *exchange, *journal, reason);
            }
        }

        #[inline(never)]
        #[no_mangle]
        pub fn $name(
            book: &mut usize,
            user: $identity,
            _key: &u64,
            order: Order,
            exchange: &mut usize,
            journal: &mut usize,
        ) {
            // Own this vector separately so it is dropped before the legs
            // even if a cancellation unwinds.
            let children = order.children;
            for &oid in &children {
                $tree(book, user, oid, exchange, journal, 2);
            }
        }
    };
}
wrapper!(borrowed, tree_borrowed, &User);
wrapper!(copied, tree_copied, User);
// Keep the full reason argument observable across the call boundary.
#[no_mangle]
pub fn borrowed_callback() -> fn(&mut usize, &User, u64, &mut usize, &mut usize, u8) {
    tree_borrowed
}
#[no_mangle]
pub fn copied_callback() -> fn(&mut usize, User, u64, &mut usize, &mut usize, u8) {
    tree_copied
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    type Call = (usize, User, u64, usize, usize, u8);
    thread_local! { static CALLS: RefCell<Vec<Call>> = const { RefCell::new(Vec::new()) }; }

    pub fn observe(b: usize, u: User, oid: u64, e: usize, j: usize, r: u8) {
        CALLS.with(|calls| calls.borrow_mut().push((b, u, oid, e, j, r)));
    }

    fn order(ids: &[u64], legs: Option<Vec<[u64; 4]>>) -> Order {
        let mut children = Vec::with_capacity(3);
        children.extend_from_slice(ids);
        Order {
            prefix: [0; 6],
            children,
            gap: [0; 2],
            legs,
            suffix: [0; 9],
        }
    }

    #[test]
    fn copied_record_layout() {
        assert_eq!(std::mem::size_of::<Order>(), 0xb8);
        assert_eq!(std::mem::offset_of!(Order, children), 0x30);
        assert_eq!(std::mem::offset_of!(Order, legs), 0x58);
    }

    #[test]
    fn calls_use_length_and_forward_reason_two() {
        let user = std::array::from_fn(|i| i as u8);
        for ids in [&[][..], &[0x1111, 0x2222], &[0, u64::MAX, 0]] {
            let expected: Vec<_> = ids.iter().map(|&id| (1, user, id, 3, 4, 2)).collect();
            borrowed(&mut 1, &user, &99, order(ids, None), &mut 3, &mut 4);
            assert_eq!(CALLS.with(|c| c.take()), expected);
            copied(
                &mut 1,
                user,
                &99,
                order(ids, Some(Vec::with_capacity(2))),
                &mut 3,
                &mut 4,
            );
            assert_eq!(CALLS.with(|c| c.take()), expected);
        }
    }
}
