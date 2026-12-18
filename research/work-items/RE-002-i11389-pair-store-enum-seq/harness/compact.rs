// Adds CompactFormatter users of the integer writers to a crate.
#[inline(never)]
fn compact() {
    let _ = black_box(serde_json::to_vec(black_box(&(1u64, 1u32, 1i64, 1u8, true, String::new(), 1.0f64))));
    let _ = black_box(serde_json::to_vec(black_box(&BTreeMap::<u64, u64>::new())));
    let _ = black_box(serde_json::to_vec(black_box(&BTreeMap::<i64, i64>::new())));
    let _ = black_box(serde_json::to_vec(black_box(&BTreeMap::<u32, u32>::new())));
    let _ = black_box(serde_json::to_vec(black_box(&BTreeMap::<u8, u8>::new())));
    let _ = black_box(serde_json::to_vec(black_box(&BTreeMap::<String, String>::new())));
}
