// MIT. Link-only reconstruction of the enabled DNS and IPv6 branches.
#![no_std]
use core::ffi::{c_char, c_int, c_long, c_void};

unsafe extern "C" {
    fn SSL_ctrl(ssl: *mut c_void, cmd: c_int, arg: c_long, ptr: *mut c_void) -> c_long;
    fn SSL_get0_param(ssl: *mut c_void) -> *mut c_void;
    fn X509_VERIFY_PARAM_set_hostflags(param: *mut c_void, flags: u32);
    fn X509_VERIFY_PARAM_set1_host(param: *mut c_void, host: *const c_char, len: usize) -> c_int;
    fn X509_VERIFY_PARAM_set1_ip(param: *mut c_void, ip: *const u8, len: usize) -> c_int;
}

/// Requires a valid SSL object and an already classified peer identifier.
/// A null ip6 selects a nonempty NUL-terminated DNS name (len excludes NUL).
/// Otherwise ip6 addresses 16 octets in network order.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn configure_peer115(
    ssl: *mut c_void, dns: *mut c_char, len: usize, ip6: *const u8,
) -> bool {
    unsafe {
        if ip6.is_null() && SSL_ctrl(ssl, 55, 0, dns.cast()) as c_int <= 0 {
            return false;
        }
        let param = SSL_get0_param(ssl);
        X509_VERIFY_PARAM_set_hostflags(param, 4);
        if ip6.is_null() {
            X509_VERIFY_PARAM_set1_host(param, dns, len) > 0
        } else {
            X509_VERIFY_PARAM_set1_ip(param, ip6, 16) > 0
        }
    }
}
