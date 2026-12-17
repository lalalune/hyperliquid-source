#[path = "candidate.rs"] mod recovery;
use recovery::Buffer;
fn emit(capacity: usize, length: usize, fail: usize, value: u32) {
    let mut b = Buffer::new(&vec![0xa5; length], capacity).unwrap();
    let mut requests = Vec::new();
    let status = b.write_u32(value, |old, new| {
        requests.push((old,new));
        fail == 0 || requests.len() != fail
    });
    let trace = requests.iter().map(|(a,b)|format!("{a}:{b}")).collect::<Vec<_>>().join(",");
    let bytes = b.bytes().iter().map(|v|format!("{v:02x}")).collect::<String>();
    println!("{capacity}\t{length}\t{fail}\t{value}\t{}\t{}\t{trace}\t{bytes}", status as u8,b.capacity());
}
fn main() {
    assert!(Buffer::new(&[0],0).is_none());
    assert!(Buffer::new(&[],usize::MAX).is_none());
    let mut values = vec![0,1,127,128,255,256,65535,65536,0x12345678,u32::MAX];
    for bit in 0..32 { for v in [(1u32<<bit).wrapping_sub(1),1u32<<bit,(1u32<<bit).wrapping_add(1)] {values.push(v);} }
    for c in 0..=20 {for n in 0..=c {for f in 0..=2 {for &v in &values {emit(c,n,f,v);}}}}
    // Exercise every possible halfword in each half of the payload.
    for v in 0..=65535u32 { emit(8,3,0,(v<<16)|0xa55a); emit(8,3,0,0x5aa50000|v); }
}
