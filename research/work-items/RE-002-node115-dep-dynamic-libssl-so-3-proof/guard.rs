#![no_std]
use core::ffi::c_void;

#[repr(C)]
struct StreamState {
    stream: [u8; 32],
    context: *mut c_void,
}

unsafe extern "C" {
    fn SSL_get_rbio(ssl: *mut c_void) -> *mut c_void;
    fn BIO_get_data(bio: *mut c_void) -> *mut StreamState;
}

/// # Safety
/// The guard must reference a live SSL with an attached read BIO whose
/// application data permits exclusive access to the context field.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn clear_context(guard: &*mut c_void) {
    unsafe {
        let state = BIO_get_data(SSL_get_rbio(*guard));
        (*state).context = core::ptr::null_mut();
    }
}
