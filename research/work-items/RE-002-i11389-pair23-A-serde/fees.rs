use family_b::misc::NewFeeSchedule;

#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

fn decode(text: &str) -> serde_json::Result<NewFeeSchedule> {
    serde_json::from_str(text)
}

fn main() {
    std::hint::black_box(decode as fn(&str) -> _);
}
