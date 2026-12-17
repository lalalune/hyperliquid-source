#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let bytes: Vec<u8> = (0..=255).collect();
    for i in 0..=bytes.len() {
        println!("{}", const_hex::encode_prefixed(&bytes[..i]));
        println!("{}", const_hex::encode_prefixed(&bytes[i..]));
    }
}
