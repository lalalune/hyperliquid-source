//! A method on tokio's `Timeout`. rustc puts it in the codegen unit of the exchange poll.
use std::net::SocketAddr;
use tokio::time::Timeout;

/// Describe an operation that ran out of time together with its last failure.
pub trait Expired {
    fn expired(&self, address: &SocketAddr, failure: Option<String>) -> usize;
}
impl<F> Expired for Timeout<F> {
    fn expired(&self, address: &SocketAddr, failure: Option<String>) -> usize {
        println!("{address} timed out: {failure:?}");
        failure.map_or(0, |text| text.len())
    }
}
