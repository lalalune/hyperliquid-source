extern crate result_simd;
use std::io::{self, BufRead};
fn main() {
    assert!(std::is_x86_feature_detected!("ssse3"), "probe needs SSSE3");
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (offset, hex) = line.split_once(':').unwrap();
        let offset: usize = offset.parse().unwrap();
        let data: Vec<u8> = hex
            .as_bytes()
            .chunks_exact(2)
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect();
        let mut input = vec![0xa5; offset];
        input.extend_from_slice(&data);
        let mut output = vec![0xa5; offset + 2 * data.len() + 16];
        unsafe {
            result_simd::result_hex_ssse3(&input[offset..], output.as_mut_ptr().add(offset));
        }
        assert!(output[..offset].iter().all(|b| *b == 0xa5));
        assert!(output[offset + 2 * data.len()..].iter().all(|b| *b == 0xa5));
        assert_eq!(&input[offset..], data);
        let joined = unsafe { result_simd::format_result_bytes_ssse3(&data) };
        eprintln!("{}", joined);
        println!(
            "{}",
            std::str::from_utf8(&output[offset..offset + 2 * data.len()]).unwrap()
        );
    }
}
