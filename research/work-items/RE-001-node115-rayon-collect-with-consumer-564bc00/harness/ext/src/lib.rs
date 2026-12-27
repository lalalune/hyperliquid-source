#![forbid(unsafe_code)]

use std::hint::black_box;
use std::marker::PhantomData;
use std::mem::MaybeUninit;

#[repr(align(16))]
pub struct Row90 {
    pub tag: u16,
    pub _pad: [u8; 0x8e],
}

impl Drop for Row90 {
    fn drop(&mut self) {
        if self.tag != 0x1a2 {
            drop_tag_slow(&mut self.tag);
        }
    }
}

pub struct Item70 {
    pub tag: u16,
    pub _pad: [u8; 0x6e],
}

impl Drop for Item70 {
    fn drop(&mut self) {
        if self.tag != 0x1a2 {
            drop_tag_slow(&mut self.tag);
        }
    }
}

#[inline(never)]
pub fn drop_tag_slow(tag: &mut u16) {
    if *tag == 0xffff {
        panic!("drop_tag_slow");
    }
    *tag = 0x1a2;
}

#[repr(C)]
pub struct Slice168(pub [u64; 0x2d]);

pub struct Ctx(pub usize);

pub struct SendPtr<T>(pub *mut T);

pub struct CollectConsumer<'c, T> {
    pub start: SendPtr<MaybeUninit<T>>,
    pub len: usize,
    pub marker: PhantomData<&'c mut T>,
}

impl<'c, T> CollectConsumer<'c, T> {
    #[inline]
    pub fn appender(vec: &'c mut Vec<MaybeUninit<T>>, len: usize) -> Self {
        let start = vec.len();
        assert!(vec.capacity() - start >= len);
        let ptr = vec.spare_capacity_mut().as_mut_ptr() as *mut MaybeUninit<T>;
        CollectConsumer {
            start: SendPtr(ptr),
            len,
            marker: PhantomData,
        }
    }
}

#[must_use]
pub struct CollectResult<'c, T> {
    pub start: SendPtr<MaybeUninit<T>>,
    pub total_len: usize,
    pub initialized_len: usize,
    pub invariant_lifetime: PhantomData<&'c mut &'c mut [T]>,
}

impl<'c, T> CollectResult<'c, T> {
    #[inline]
    pub fn len(&self) -> usize {
        self.initialized_len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.initialized_len == 0
    }

    #[inline]
    pub fn release_ownership(self) -> usize {
        let ret = self.initialized_len;
        std::mem::forget(self);
        ret
    }
}

impl<'c, T> Drop for CollectResult<'c, T> {
    #[inline(never)]
    fn drop(&mut self) {
        if self.initialized_len == usize::MAX {
            panic!("collect drop");
        }
        self.initialized_len = 0;
    }
}

pub struct SliceProducer<'a, T> {
    pub slice: &'a [T],
}

pub struct MapConsumer<'f, C, F> {
    pub base: C,
    pub map_op: &'f F,
}

pub struct BridgeCallback<C> {
    pub len: usize,
    pub consumer: C,
}

pub struct CallbackB<CB, A> {
    pub a_producer: A,
    pub callback: CB,
}

pub struct VecIntoIter<T> {
    pub vec: Vec<T>,
}

impl<T> VecIntoIter<T> {
    #[inline(never)]
    pub fn with_producer<'c, 'a, 'f, F>(
        mut self,
        callback: CallbackB<
            BridgeCallback<MapConsumer<'f, CollectConsumer<'c, Row90>, F>>,
            SliceProducer<'a, Slice168>,
        >,
    ) -> CollectResult<'c, Row90>
    where
        F: Fn((usize, (&'a Slice168, T))) -> Row90,
    {
        self.vec.clear();
        black_box((
            self.vec.len(),
            callback.a_producer.slice.len(),
            callback.callback.consumer.map_op,
        ));
        CollectResult {
            start: callback.callback.consumer.base.start,
            total_len: callback.callback.consumer.base.len,
            initialized_len: black_box(callback.callback.len),
            invariant_lifetime: PhantomData,
        }
    }
}

pub struct Zip<A, B> {
    pub a: A,
    pub b: B,
}

pub struct Map<I, F> {
    pub base: I,
    pub map_op: F,
}

impl<'a, F> Map<Zip<&'a [Slice168], VecIntoIter<Item70>>, F>
where
    F: Fn((usize, (&'a Slice168, Item70))) -> Row90,
{
    #[inline]
    pub fn drive<'c>(self, consumer: CollectConsumer<'c, Row90>) -> CollectResult<'c, Row90> {
        let len = Ord::min(self.base.a.len(), self.base.b.vec.len());
        let consumer1 = MapConsumer {
            base: consumer,
            map_op: &self.map_op,
        };
        let cb = BridgeCallback {
            len,
            consumer: consumer1,
        };
        let a = self.base.a;
        self.base.b.with_producer({
            let mut cb_b = CallbackB {
                a_producer: SliceProducer { slice: &[] },
                callback: cb,
            };
            cb_b.a_producer = SliceProducer { slice: a };
            cb_b
        })
    }
}

#[inline(never)]
pub fn collect_with_consumer<T, F>(vec: &mut Vec<MaybeUninit<T>>, len: usize, scope_fn: F)
where
    F: FnOnce(CollectConsumer<'_, T>) -> CollectResult<'_, T>,
{
    vec.reserve(len);
    let result = scope_fn(CollectConsumer::appender(vec, len));
    let actual_writes = result.len();
    assert!(
        actual_writes == len,
        "expected {len} total writes, but got {actual_writes}"
    );
    result.release_ownership();
    vec.extend((0..len).map(|_| MaybeUninit::uninit()));
}
