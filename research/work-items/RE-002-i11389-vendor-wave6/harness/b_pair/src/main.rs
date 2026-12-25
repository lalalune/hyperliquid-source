#![forbid(unsafe_code)]
fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() > 1 {
        l_pair::exercise(a[1].as_bytes());
    }
}
