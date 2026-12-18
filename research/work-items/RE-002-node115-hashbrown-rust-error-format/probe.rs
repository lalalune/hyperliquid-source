use std::error::Error;

#[inline(never)]
fn erase<T: Error + 'static>(value: &T) -> &dyn Error {
    value
}

fn main() {
    type Receiver = secp256k1::Error;
    std::hint::black_box(erase::<Receiver> as fn(&Receiver) -> &dyn Error);
}
