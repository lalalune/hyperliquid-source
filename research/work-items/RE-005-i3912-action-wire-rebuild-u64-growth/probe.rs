#[path = "../../../src/node115-twap-action-wire/u64_growth.rs"]
mod recovery;
use recovery::Buffer;
fn main() {
    assert!(Buffer::new(&[0], 0).is_none());
    assert!(Buffer::new(&[], usize::MAX).is_none());
    for capacity in 0..=40 {
        for length in 0..=capacity {
            for fail in 0..=2 {
                for value in [0, 127, 255, 65535, 0xffff_ffff, 0x1_0000_0000, 0x0123_4567_89ab_cdef, u64::MAX] {
                    let mut b = Buffer::new(&vec![0xa5; length], capacity).unwrap();
                    let mut requests = Vec::new();
                    let status = b.write_u64(value, |old, new| {
                        requests.push((old, new));
                        fail == 0 || requests.len() != fail
                    });
                    let trace = requests.iter().map(|(a,b)|format!("{a}:{b}")).collect::<Vec<_>>().join(",");
                    let bytes = b.bytes().iter().map(|v|format!("{v:02x}")).collect::<String>();
                    println!("{capacity}\t{length}\t{fail}\t{value}\t{}\t{}\t{trace}\t{bytes}", status as u8, b.capacity());
                }
            }
        }
    }
}
