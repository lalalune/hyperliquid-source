// MIT. Executes only independently authored Rust.
mod probe;
fn main(){probe::retain_abi();std::hint::black_box(probe::clamped as fn(&probe::Meta,usize,u64)->u64);}
