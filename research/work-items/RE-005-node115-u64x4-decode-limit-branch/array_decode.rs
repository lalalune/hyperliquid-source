impl<R: Reader> DecoderImpl<R, Configuration> {
    #[inline(always)]
    pub fn unclaim_bytes_read(&mut self, n: usize) {
        if self.config.limit().is_some() {
            self.bytes_read -= n;
        }
    }
}

pub fn collect_into_array<E, I, T, const N: usize>(iter: &mut I) -> Option<Result<[T; N], E>>
where I: Iterator<Item = Result<T, E>> {
    use core::mem::{self, MaybeUninit};
    if N == 0 { return unsafe { Some(Ok(mem::zeroed())) }; }
    struct Guard<'a, T, const N: usize> { array_mut: &'a mut [MaybeUninit<T>; N], initialized: usize }
    impl<T, const N: usize> Drop for Guard<'_, T, N> {
        fn drop(&mut self) {
            debug_assert!(self.initialized <= N);
            unsafe { core::ptr::drop_in_place(core::slice::from_raw_parts_mut(self.array_mut.as_mut_ptr() as *mut T, self.initialized)); }
        }
    }
    let mut array: [MaybeUninit<T>; N] = unsafe { MaybeUninit::uninit().assume_init() };
    let mut guard = Guard { array_mut: &mut array, initialized: 0 };
    while let Some(item_rslt) = iter.next() {
        let item = match item_rslt { Err(err) => return Some(Err(err)), Ok(elem) => elem };
        unsafe { guard.array_mut.get_unchecked_mut(guard.initialized).write(item); }
        guard.initialized += 1;
        if guard.initialized == N {
            mem::forget(guard);
            let out = unsafe { (&array as *const _ as *const [T; N]).read() };
            return Some(Ok(out));
        }
    }
    None
}

impl<T: Decode, const N: usize> Decode for [T; N] {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        decoder.claim_bytes_read(core::mem::size_of::<[T; N]>())?;
        let result = collect_into_array(&mut (0..N).map(|_| {
            decoder.unclaim_bytes_read(core::mem::size_of::<T>());
            T::decode(decoder)
        }));
        result.unwrap()
    }
}

#[inline(never)] pub fn cfg1000() -> Configuration { Configuration { limit: std::hint::black_box(Some(1000)) } }
