use std::error::Error;

#[inline(never)]
fn erase<T: Error + 'static>(value: &T) -> &dyn Error {
    value
}

fn main() {
    #[cfg(body)]
    type Receiver = Box<http_body::LengthLimitError>;
    #[cfg(util)]
    type Receiver = Box<http_body_util::LengthLimitError>;
    std::hint::black_box(erase::<Receiver> as fn(&Receiver) -> &dyn Error);
}
