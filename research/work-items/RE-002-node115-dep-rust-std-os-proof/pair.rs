use std::io;
use std::os::fd::FromRawFd;
use std::os::unix::net::UnixStream;

extern "C" {
    fn socketpair(domain: i32, kind: i32, protocol: i32, pair: *mut i32) -> i32;
}

// Linux x86-64 only. Keep the Rust Result ABI visible in the object.
#[no_mangle]
pub fn pair(kind: i32) -> io::Result<(UnixStream, UnixStream)> {
    let flags = kind | 0x80800;
    let mut fds = [-1; 2];
    // SAFETY: socketpair writes two descriptors on success. Each fresh
    // descriptor is transferred to exactly one owning stream.
    unsafe {
        if socketpair(1, flags, 0, fds.as_mut_ptr()) < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((UnixStream::from_raw_fd(fds[0]), UnixStream::from_raw_fd(fds[1])))
    }
}
