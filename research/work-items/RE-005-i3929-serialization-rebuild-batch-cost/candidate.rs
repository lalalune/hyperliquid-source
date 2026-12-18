//! MIT: independent native ABI recovery. Hooks are explicit unresolved dependencies.
#![allow(dead_code)]
pub enum Error { E0, E1([usize;2]), E2([usize;2]), E3([usize;3]), E4, E5([usize;2]), E6([usize;2]), E7([usize;2]) }
pub type Outcome = Result<(), Error>;
pub struct Encoder<'a> { pub counter: &'a mut usize, pub config: Option<usize> }
pub struct Input { pub callback: fn(&mut usize) -> Outcome }
#[inline(never)]
fn encode_batch(value: &&Input, e: &mut Encoder<'_>) -> Outcome {
    #[cfg(wrapper_checks)] {
        assert!(e.config.is_none());
        assert_eq!((&e.counter as *const _ as usize) - (e as *const _ as usize), 16);
    }
    (std::hint::black_box(value).callback)(std::hint::black_box(e).counter)
}
unsafe extern "C" {
    fn release_storage(pointer: usize, size: usize, flags: usize);
    fn observe_io(inner: usize);

}
#[inline(never)]
// Harness hook, not the implementation of native 0x57e1970.
fn release_io(inner: usize) { unsafe { observe_io(inner) }; }
#[inline(never)]
#[no_mangle]
pub fn batch_cost(value: &Input) -> usize {
    let mut counter = 0;
    let value = &{value};
    let mut encoder = Encoder { counter: &mut counter, config: None };
    let result = encode_batch(value, &mut encoder);
    if let Err(error) = result {
        match error {
            Error::E0 | Error::E1(_) | Error::E2(_) | Error::E4 | Error::E6(_) => (),
            Error::E3([capacity, pointer, _]) => if capacity != 0 { unsafe { release_storage(pointer, capacity, 0) } },
            Error::E5([_, inner]) => release_io(inner),
            Error::E7([pointer, _]) => unsafe { release_storage(pointer, 16, 0) },
        }
    }
    counter
}
