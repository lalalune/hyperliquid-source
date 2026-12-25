use node115_startup_output::ReplicaStyleValidator;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(
        ReplicaStyleValidator::validate as fn(&ReplicaStyleValidator, String) -> Result<(), String>,
    );
}
