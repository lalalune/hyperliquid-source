use std::io::Read;
fn main() {
    let mut data = Vec::new();
    std::io::stdin().read_to_end(&mut data).unwrap();
    assert_eq!(data.len() % 219, 0);
    let mut calls = 0;
    for row in data.chunks_exact(219) {
        let mut called = false;
        let result = model::equal(row[..32].try_into().unwrap(),row[32..64].try_into().unwrap(), u64::from_le_bytes(row[211..].try_into().unwrap()), |a,b| {
            called = true;
            calls += 1;
            for (actual,expected) in a.iter().chain(b).zip(row[64..208].chunks_exact(8)) {
                assert_eq!(actual.to_le_bytes(),expected);
            }
            row[208] != 0
        });
        assert_eq!([result as u8,called as u8], row[209..211]);
    }
    println!("Rust PASS {} cases, {} calls, {} words",data.len()/219,calls,calls*18);
}
