use l1map_unique_rows::{Address, User, both};
fn main() {
    let n = std::env::args().count() as u8;
    println!("{:?}", both((0..n).map(|i| (User([i; 20]), Address([n; 20]))).collect()));
}
