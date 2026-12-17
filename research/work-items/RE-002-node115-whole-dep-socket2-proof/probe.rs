use std::os::fd::AsRawFd;

#[no_mangle]
pub fn borrowed(s: &std::net::TcpListener) -> i32 {
    socket2::SockRef::from(s).as_raw_fd()
}
