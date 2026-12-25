#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use tokio::net::TcpSocket;
use std::net::SocketAddr;
fn main() { std::hint::black_box((start, STREAM)); }
#[unsafe(no_mangle)]
pub fn start(socket:TcpSocket,addr:SocketAddr)->std::pin::Pin<Box<dyn std::future::Future<Output=std::io::Result<tokio::net::TcpStream>>>> {
 Box::pin(socket.connect(addr))
}
#[unsafe(no_mangle)]
pub static STREAM: unsafe fn(*mut tokio::net::TcpStream) = std::ptr::drop_in_place;
