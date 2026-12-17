#[path = "../../../../src/node115-slice20-equal/tag95_headers.rs"]
#[allow(dead_code)]
mod tag95_headers;
#[path = "../../../../src/node115-slice20-equal/tag95_records.rs"]
mod records;
use tag95_headers::State;

#[unsafe(no_mangle)]
pub fn compare(image: &[u8], a: &State, b: &State) -> u64 {
    match records::equal(image, a, b) {
        Ok(result) => result as u64,
        Err(records::Fault::Call(site)) => site,
        Err(records::Fault::Bounds) => panic!(),
    }
}

#[allow(dead_code)]
fn main() {
    use std::io::Read;
    let mut stdin = std::io::stdin().lock();
    let mut size = [0; 8];
    while stdin.read_exact(&mut size).is_ok() {
        let mut word = || {
            let mut bytes = [0; 8];
            stdin.read_exact(&mut bytes).unwrap();
            u64::from_le_bytes(bytes)
        };
        let a = core::array::from_fn(|_| word());
        let b = core::array::from_fn(|_| word());
        let mut image = vec![0; u64::from_le_bytes(size) as usize];
        stdin.read_exact(&mut image).unwrap();
        println!("{}", compare(&image, &a, &b));
    }
}
