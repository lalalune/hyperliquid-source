use std::io::Read;
fn main() {
    let mut data = Vec::new();
    std::io::stdin().read_to_end(&mut data).unwrap();
    assert_eq!(data.len() % 67, 0);
    for row in data.chunks_exact(67) {
        let left = row[..32].try_into().unwrap();
        let right = row[32..64].try_into().unwrap();
        let mut called = false;
        let result = model::equal(left, right, |a,b| {
            assert!(std::ptr::eq(a,left) && std::ptr::eq(b,right));
            called = true;
            row[64] != 0
        });
        assert_eq!([result as u8,called as u8], row[65..]);
    }
    println!("Rust decisions and helper calls PASS {}",data.len()/67);
}
