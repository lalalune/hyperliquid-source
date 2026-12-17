use bincode_fork::*;
pub struct Signature { pub r: [u64; 4], pub s: [u64; 4], pub v: u8 }
#[inline(never)]
fn dec_sig(d: &mut DecoderImpl<SliceReader<'_>, Configuration>) -> Result<Signature, DecodeError> {
    Ok(Signature { r: Decode::decode(d)?, s: Decode::decode(d)?, v: Decode::decode(d)? })
}
fn main() {
    let buf = std::hint::black_box(vec![0u8; 100]);
    let mut d = DecoderImpl { reader: SliceReader { slice: &buf }, config: cfg1000(), bytes_read: 0 };
    let r = dec_sig(&mut d);
    std::hint::black_box(r.map(|s| s.r[0] + s.s[1] + s.v as u64).ok());
}
