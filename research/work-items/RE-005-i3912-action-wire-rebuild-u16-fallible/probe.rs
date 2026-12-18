#[path="candidate.rs"] mod recovery;
use recovery::Writer;
fn case(cap: usize, len: usize, fail: usize, value: u16) {
    let prefix: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(37)).collect();
    let mut w = Writer::new(&prefix, cap).unwrap();
    let mut calls = Vec::new();
    let status = w.write(value, |a,b| { calls.push((a,b)); calls.len() != fail });
    println!("{cap} {len} {fail} {value} {} {} {} {}", status as u8, w.capacity(),
        calls.iter().map(|(a,b)|format!("{a}:{b}")).collect::<Vec<_>>().join(","),
        w.bytes().iter().map(|b|format!("{b:02x}")).collect::<String>());
}
fn main() {
    for c in 0..=32 { for n in 0..=c { for f in 0..=2 {
        for v in [0,1,127,128,255,256,32767,32768,65534,65535] { case(c,n,f,v); }
    } } }
    for v in 0..=u16::MAX { case(3,0,0,v); case(1,0,1,v); }
}
