#![forbid(unsafe_code)]
use bincode_fork::*;
fn main() {
    let f_arr_sw: fn(&[u64; 4], &mut EncoderImpl<SizeWriter, Configuration>) -> Result<(), EncodeError> = <[u64; 4] as Encode>::encode;
    let f_arr_swref: fn(&[u64; 4], &mut EncoderImpl<&'static mut SizeWriter, Configuration>) -> Result<(), EncodeError> = <[u64; 4] as Encode>::encode;
    let _ = std::hint::black_box((f_arr_sw as usize, f_arr_swref as usize));

    let mut sw = SizeWriter { bytes_written: std::hint::black_box(0) };
    let _ = std::hint::black_box(varint_encode_usize(&mut sw, Endian::Little, std::hint::black_box(999)));

    let mut v1: Vec<u64> = Vec::new();
    v1.reserve(std::hint::black_box(17));
    let mut v2: Vec<[u8; 32]> = Vec::new();
    v2.reserve(std::hint::black_box(17));
    let mut vw = VecWriter { inner: Vec::new() };
    vw.inner.reserve(std::hint::black_box(17));
    let _ = std::hint::black_box(varint_encode_u64(&mut vw, Endian::Little, std::hint::black_box(999)));
    let _ = std::hint::black_box((v1, v2, vw));
}
