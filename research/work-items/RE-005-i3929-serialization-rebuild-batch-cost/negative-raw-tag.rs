//! MIT: independent native ABI recovery. Hooks are explicit unresolved dependencies.
#![allow(dead_code)]
#[repr(C)]
pub struct Outcome { pub tag: usize, pub a: usize, pub b: usize, pub c: usize }
#[repr(C)]
pub struct Encoder<'a> { pub config: Option<usize>, pub counter: &'a mut usize }
pub struct Input { pub callback: fn(&mut usize) -> Outcome }
#[inline(never)]
pub fn encode_batch(value: &&Input, e: &mut Encoder<'_>) -> Outcome {
    (std::hint::black_box(value.callback))(std::hint::black_box(&mut *e.counter))
}
unsafe extern "C" {
    fn release_storage(pointer: usize, size: usize, flags: usize);
    fn release_io(inner: usize);
}
#[inline(never)]
#[no_mangle]
pub fn batch_cost(value: &Input) -> usize {
    let mut counter = 0;
    let mut encoder = Encoder { config: None, counter: &mut counter };
    let result = encode_batch(&value, &mut encoder);
    if result.tag != 8 {
        match result.tag {
            0 | 1 | 2 | 4 | 6 => (),
            3 => if result.a != 0 { unsafe { release_storage(result.b, result.a, 0) } },
            5 => unsafe { release_io(result.b) },
            7 => unsafe { release_storage(result.a, 16, 0) },
            _ => unreachable!(),
        }
    }
    counter
}
