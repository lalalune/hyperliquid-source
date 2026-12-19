#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let path = std::env::args().nth(1).unwrap_or_default();
    println!("{}", model::ext_a::is(&path) | model::ext_b::is(&path) | model::ext_c::is(&path));
    println!("{:?}", model::load(&path).ok());
    println!("{:?}", reload::load(&path).ok());
    println!("{:?}", reload::load_lt(&path).ok());
    println!("{:?}", model::write_default(&path).ok());
    println!("{:?} {:?}", model::other_json(&path), model::other_rmp(path.as_bytes()));
}
