#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    if std::env::args().len() < 2 {
        return;
    }
    p19_e0::run();
    p19_e1::run();
    p19_e2::run();
    p19_e3::run();
    p19_e4::run();
    p19_e5::run();
    p19_e6::run();
    p19_e7::run();
    p19_e8::run();
    p19_e9::run();
    p19_f0::run();
    p19_f1::run();
    p19_f2::run();
    p19_f3::run();
    p19_f4::run();
    p19_g0::run();
    p19_g1::run();
    p19_g2::run();
    p19_g3::run();
    p19_g4::run();
    p19_g5::run();
    p19_g7::run();
    p19_g8::run();
    p19_g9::run();
}
