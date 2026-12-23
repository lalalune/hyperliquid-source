#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    println!("{}", s32x22::run() + s22x2::run() + s37x0::run() + s29x17::run() + s28x19::run() + s38x15::run() + s33x17::run() + s38x11::run() + s31x19::run() + s32x19::run() + s34x20::run() + s33x5::run() + s37x8::run() + s30x4::run() + s34x21::run() + s31x9::run() + s37x10::run() + s48x6::run() + s44x23::run() + s47x7::run() + s46x6::run() + s68x23::run() + s75x10::run() + s112x11::run() + s67x16::run() + s54x7::run() + s75x16::run() + s191x22::run() + s198x22::run() + s187x1::run());
}
