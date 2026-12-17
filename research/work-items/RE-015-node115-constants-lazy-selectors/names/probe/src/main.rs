use global_constants::AwsName;
use std::fmt::Display;
use std::str::FromStr;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

static NAMES: [&str; AwsName::COUNT] = {
    let mut names = [""; AwsName::COUNT];
    let mut i = 0;
    while i < names.len() {
        names[i] = AwsName::ALL[i].as_str();
        i += 1;
    }
    names
};

fn main() {
    std::hint::black_box(<AwsName as Display>::fmt as fn(_, _) -> _);
    std::hint::black_box(AwsName::from_str as fn(_) -> _);
    std::hint::black_box(&NAMES);
}
