#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[unsafe(no_mangle)]
pub fn insert(ext:&mut http::Extensions, ip:std::net::IpAddr) {
    ext.insert(ip);
}
fn main(){std::hint::black_box(insert);}
