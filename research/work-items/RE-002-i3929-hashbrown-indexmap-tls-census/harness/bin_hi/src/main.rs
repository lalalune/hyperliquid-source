#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let buf = if args.len() > 1 { args[1].as_bytes() } else { &[0x80u8, 0x00][..] };
    hl_i3929_hi_lib::exercise_all(buf);
}
