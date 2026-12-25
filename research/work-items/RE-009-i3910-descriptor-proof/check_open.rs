// The Error declaration is taken directly from rocksdb 0.21.0 during the build.
include!("declaration.rs");

#[no_mangle]
pub fn check_open(input: Result<usize, Error>) -> usize {
    input.unwrap()
}
