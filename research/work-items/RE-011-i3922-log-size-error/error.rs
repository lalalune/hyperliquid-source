//! RE-011 #3922. Node #115 log-size rejection and public constructor controls. MIT.
use jsonrpsee_types::ErrorObjectOwned;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Named pointers let the comparison identify each monomorphization by its
// arguments before considering the extent or any body bytes.
#[no_mangle]
pub static DATA: fn(i32, &'static str, Option<String>) -> ErrorObjectOwned =
    ErrorObjectOwned::owned::<String>;
#[no_mangle]
pub static BORROWED_DATA: fn(i32, &'static str, Option<&'static str>) -> ErrorObjectOwned =
    ErrorObjectOwned::owned::<&str>;
#[no_mangle]
pub static OWNED_MSG: fn(i32, String, Option<String>) -> ErrorObjectOwned =
    ErrorObjectOwned::owned::<String>;

fn main() {
    std::hint::black_box(&DATA);
    std::hint::black_box(&BORROWED_DATA);
    std::hint::black_box(&OWNED_MSG);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collector_error() {
        let limit: usize = 1 << 20;
        let data = format!("Exceeded max limit of {limit}");
        let error = DATA(-32008, "Response is too big", Some(data));
        assert_eq!(error.code(), -32008);
        assert_eq!(error.message(), "Response is too big");
        assert_eq!(
            error.data().unwrap().get(),
            r#""Exceeded max limit of 1048576""#
        );
    }

    #[test]
    fn code_dispatch_and_absent_data() {
        for code in [
            -32700, -32604, -32603, -32602, -32601, -32600, -32599, -32007,
        ] {
            let error = DATA(code, "", None);
            assert_eq!(error.code(), code);
            assert_eq!(error.message(), "");
            assert!(error.data().is_none());
        }
    }
}
