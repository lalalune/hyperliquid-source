#![forbid(unsafe_code)]
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    if std::env::args().len() < 2 {
        return;
    }
    hl_node115_w20c_dq::exercise();
    hl_node115_w20c_nv::exercise();
    hl_node115_w20c_vs::exercise();
    hl_node115_w20c_fl::exercise();
    hl_node115_w20c_dqt0::exercise();
    hl_node115_w20c_dqt1::exercise();
    hl_node115_w20c_dqt2::exercise();
    hl_node115_w20c_dqt3::exercise();
    hl_node115_w20c_dqt4::exercise();
    hl_node115_w20c_dqt5::exercise();
    hl_node115_w20c_dqt6::exercise();
    hl_node115_w20c_dqt7::exercise();
}
