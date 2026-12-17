mod fu;
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn root(directory: &String) {
    fu::mark_tar_complete(directory, ensure::ensure);
}

fn main() {
    std::hint::black_box(root as fn(&String));
}
