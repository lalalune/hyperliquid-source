use std::hint::black_box;
use two_pass::{EncodeError, EncoderConfig, Greeting, encode_sized};

#[global_allocator]
static ALLOCATOR: jem_shim::JemShim = jem_shim::JemShim;

// Without this function 0x232b860 is the last one of its object and its record is padded to eight bytes. #115 has no
// such padding there.
#[inline(never)]
fn tail_probe(value: u64) -> u64 {
    value.rotate_left(7)
}

fn main() {
    black_box(tail_probe as fn(u64) -> u64);
    type Pass<E> = fn(&E, EncoderConfig) -> Result<Vec<u8>, EncodeError>;
    black_box((encode_sized::<Greeting> as Pass<_>, encode_sized::<std::sync::Arc<Greeting>> as Pass<_>));
}
