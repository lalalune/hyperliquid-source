//! Layout stand-in of the profiled read/write lock around a 0x68-byte value, 0x720 bytes.
use std::hint::black_box;
#[repr(C)]
pub struct ProfiledRwLock<T> {
    raw: u64,
    value: T,
    name: String,
    observers: [u64; 208],
    rows: Vec<u64>,
}
impl<T> ProfiledRwLock<T> {
    #[track_caller]
    pub fn new(value: T, name: &str) -> Self {
        let at = std::panic::Location::caller();
        let key = name.to_string();
        let mut rows = black_box(Vec::<u64>::new());
        for part in key.split('_') {
            rows.push(part.len() as u64);
            println!("{part} {}", key);
        }
        let label = format!("{name}{at}");
        let other = format!("{label}{key}");
        println!("{other} {label} {}", rows.len());
        Self { raw: 0, value, name: label, observers: black_box([0; 208]), rows }
    }
}
