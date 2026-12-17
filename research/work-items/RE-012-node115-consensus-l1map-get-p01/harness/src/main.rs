fn main() {
    let a: for<'a> fn(&'a l1get::v12::Owner, &u64) -> Option<&'a [u32; 3]> = l1get::v12::Owner::get;
    let b: for<'a> fn(&'a l1get::v32::Owner, &u64) -> Option<&'a [u64; 4]> = l1get::v32::Owner::get;
    std::hint::black_box((a, b));
}
