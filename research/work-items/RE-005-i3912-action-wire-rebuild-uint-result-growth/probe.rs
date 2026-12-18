#[path="candidate.rs"] mod candidate;
use candidate::UintBuffer;
use std::io::{self, Write};
fn main() {
    let mut out=io::BufWriter::new(io::stdout().lock());
    let mut values: Vec<u64>=(0..=255).collect();
    values.extend([256,257,65534,65535,65536,65537,0xffff_fffe,0xffff_ffff,0x1_0000_0000,0x1_0000_0001,u64::MAX,0x123456789abcdef]);
    let mut seed=0x234567891abcdefu64;
    for _ in 0..32 { seed^=seed<<13;seed^=seed>>7;seed^=seed<<17;values.push(seed); }
    for cap in 0..=12 { for len in 0..=cap { for fail in 0..=2 { for &v in &values {
        emit(&mut out,cap,len,fail,v);
    }}}}
    // Full u16 domain, with exact room for a prefixed successful write.
    for v in 0..=65535 { emit(&mut out,6,3,0,v); }
}
fn emit(out: &mut impl Write, cap:usize,len:usize,fail:usize,v:u64) {
    let mut b=UintBuffer::new(&vec![0xa5;len],cap).unwrap();
    let mut r=std::array::from_fn(|i| 0x90+i as u8);
    let mut requests=Vec::new();
    b.write_uint(&mut r,v,|old,new| {requests.push((old,new)); requests.len()!=fail});
    write!(out,"{cap} {len} {fail} {v} {} ",b.capacity()).unwrap();
    for byte in r {write!(out,"{byte:02x}").unwrap();}
    write!(out," ").unwrap();
    for &(old,new) in &requests {write!(out,"{old}:{new},").unwrap();}
    write!(out," ").unwrap();
    for byte in b.bytes() {write!(out,"{byte:02x}").unwrap();}
    writeln!(out).unwrap();
}
