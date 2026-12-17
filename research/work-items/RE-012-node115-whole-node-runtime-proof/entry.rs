use std::mem::MaybeUninit;

// Only the initial resume tag is known. Leave all other bytes opaque.
type Startup = [MaybeUninit<u8>; 0x2c40];

#[inline(never)]
fn dispatch(frame: Startup) {
    std::hint::black_box(&frame);
}

fn main() {
    let mut frame = [MaybeUninit::uninit(); 0x2c40];
    frame[0x21a].write(0);
    dispatch(frame);
}
