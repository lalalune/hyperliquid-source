#![forbid(unsafe_code)]
use tikv_jemallocator::Jemalloc;
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;
use hl_rsc_e_io_lib::{console, files};
fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 3 { return; }
    println!("{} {}", hl_rsc_e_io_lib::push(a[2].clone()), hl_rsc_e_io_lib::spawn_join());
    println!("{:?} {:?} {} {:?}", files::append(&a[2], &a[0]).is_ok(), files::copy_to(&a[2], &a[0]).ok(), files::tidy(&a[2]), files::rotate(&a[2], 3).is_ok());
    println!("{} {}", console::err_line(&a[0]).is_ok(), console::out_line(&a[0], a.len() as u64).is_ok());
}
