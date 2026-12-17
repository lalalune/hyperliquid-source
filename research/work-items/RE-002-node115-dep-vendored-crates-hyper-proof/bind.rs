use std::fmt;
use std::net::SocketAddr;
pub struct ListenError(Box<Inner>);
struct Inner {
    cause: Box<dyn std::error::Error + Send + Sync>,
}

impl fmt::Display for ListenError {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.cause.fmt(f)
    }
}

#[no_mangle]
pub fn bind_failed(addr: &&SocketAddr, error: ListenError) -> ! {
    panic!("error binding to {}: {}", *addr, error)
}
