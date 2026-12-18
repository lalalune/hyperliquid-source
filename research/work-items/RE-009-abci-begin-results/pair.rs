use std::collections::{BTreeMap, VecDeque};
use std::ptr::drop_in_place;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(u32)]
pub enum Flag {
    A,
    B,
}
type Slots = std::cell::UnsafeCell<Option<Vec<[u8; 32]>>>;
#[repr(C)]
pub struct Detail(Flag, [u64; 4], Slots, [u64; 9]);
#[repr(C)]
pub struct Header<const P: usize>(Flag, [u64; P], Option<Detail>);
pub struct Side<const P: usize> {
    tail: (Slots, [u64; 10]),
    header: Header<P>,
}
#[repr(C)]
pub struct Record<const P: usize>(Side<P>, Side<P>, [u64; 7]);
type Key = [u8; 20];
#[repr(C)]
pub struct Flat(Key, Vec<u64>);
pub enum Index {
    Flat(VecDeque<Flat>),
    Tree(BTreeMap<Key, Vec<u64>>),
}

#[repr(u16, align(16))]
pub enum Status {
    A(String, Vec<u64>, Box<Status>) = 0,
    B(Vec<Vec<u8>>) = 1,
    C([Vec<u64>; 4], u64) = 0x1a1,
}

#[repr(transparent)]
pub struct Owned<const P: usize>(std::mem::ManuallyDrop<Record<P>>);
impl<const P: usize> Drop for Owned<P> {
    #[inline(never)]
    fn drop(&mut self) {
        // SAFETY: the sole drop of the initialized inner record.
        unsafe { std::mem::ManuallyDrop::drop(&mut self.0) }
    }
}
#[repr(C)]
pub struct Payload<const N: usize>(Vec<Owned<N>>, Index);
macro_rules! outcome {
    ($result:ident,$payload:ident,$width:literal) => {
        #[repr(C)]
        pub struct $payload(std::mem::ManuallyDrop<Payload<$width>>);
        impl Drop for $payload {
            #[inline(never)]
            fn drop(&mut self) {
                // SAFETY: this wrapper owns one initialized payload and releases it once.
                unsafe {
                    std::mem::ManuallyDrop::drop(&mut self.0);
                }
            }
        }
        pub enum $result {
            Data($payload),
            Error(Status, [u64; 6]),
        }
    };
}
outcome!(First, Narrow, 5);
outcome!(Second, Wide, 6);
pub struct Pair(Vec<First>, Vec<Second>);
#[unsafe(no_mangle)]
pub fn keep() {
    macro_rules! pin {
        ($t:ty) => {
            std::hint::black_box(drop_in_place::<$t> as unsafe fn(*mut $t));
        };
    }
    pin!(Pair);
    pin!(First);
    pin!(Second);
    pin!(Narrow);
    pin!(Wide);
    pin!(Vec<First>);
    pin!(Vec<Second>);
    pin!(Record<5>);
    pin!(Record<6>);
    pin!(Status);
}

const _: () = {
    assert!(size_of::<Status>() == 112 && align_of::<Status>() == 16);
    assert!(size_of::<Record<5>>() == 632 && size_of::<Record<6>>() == 648);
    assert!(size_of::<First>() == 160 && size_of::<Second>() == 160);
    assert!(size_of::<Narrow>() == 56 && size_of::<Wide>() == 56);
    assert!(size_of::<Pair>() == 48 && size_of::<Flat>() == 48);
};
