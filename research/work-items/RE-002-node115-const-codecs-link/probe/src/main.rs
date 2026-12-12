use std::hint::black_box;
use const_oid::ObjectIdentifier;

#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let bytes = black_box(b"0x110022ff".as_slice());
    let mut target = [0u8; 4];
    black_box(const_hex::decode_to_slice(bytes, &mut target)).ok();
    black_box(const_hex::decode(bytes)).ok();
    match ObjectIdentifier::from_bytes(black_box(&target)) {
        Ok(item) => {
            black_box(item.arcs().last());
            black_box(format!("{item} {item:?}"));
        }
        Err(error) => {
            black_box(format!("{error:?}"));
        }
    }
}
