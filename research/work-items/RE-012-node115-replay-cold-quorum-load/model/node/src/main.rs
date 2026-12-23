use node::node;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let ctx = node::Ctx { pad: [0; 4] };
    let f = std::hint::black_box(node::load_replay_cold_quorum as fn(bool, u64, &node::Ctx) -> _);
    let _ = std::hint::black_box(f(std::hint::black_box(true), std::hint::black_box(3), &ctx));
    let _ = std::hint::black_box(node::other_reader(std::hint::black_box("abcd")));
    let _ = std::hint::black_box(node::other_parts(&ctx, &node::ColdQuorum::default()));
    node::drop_live(std::hint::black_box(None));
}
