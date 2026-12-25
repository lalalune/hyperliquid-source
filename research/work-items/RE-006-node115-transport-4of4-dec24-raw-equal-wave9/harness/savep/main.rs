#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use model::reader;

fn main() {
    let path = std::env::args().nth(1).unwrap_or_default();
    println!("{}", reader::ext_a::is(&path) | reader::ext_b::is(&path) | reader::ext_c::is(&path));
    println!("{:?}", reader::load(&path).ok());
    println!("{:?}", model::savep(&reader::AlertConfig { bucket_limit_mult_threshold: 1 }, &path).ok());
    println!("{:?}", reader::write_default(&path).ok());
    println!("{:?} {:?}", reader::other_json(&path), reader::other_rmp(path.as_bytes()));
}
