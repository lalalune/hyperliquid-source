#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

fn main() {
    use std::hint::black_box;
    black_box(&one::ACCESS_ONE);
    black_box(&two::DYNAMIC_TWO);
    black_box(&three::AUTHORIZED_THREE);
    black_box(&four::DYNAMIC_FOUR);
    black_box(&five::ACCESS_FIVE);
    black_box(&five::DYNAMIC_FIVE);
    black_box(&five::BLOB_CONTROL);
    black_box(&six::ACCESS_SIX);
    black_box(&seven::DYNAMIC_SEVEN);
}
