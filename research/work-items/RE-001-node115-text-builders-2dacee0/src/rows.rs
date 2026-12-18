extern crate small_map;
#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Eq, Ord, PartialEq, PartialOrd)]
pub struct Text(String);
pub fn build0(
    pairs: Vec<(String, Option<String>)>,
) -> Option<small_map::SmallMap<String, Option<String>>> {
    small_map::build(pairs)
}
pub fn release0(v: Vec<(String, Option<String>)>) {
    drop(v)
}
pub fn build1(
    pairs: Vec<(String, Option<Text>)>,
) -> Option<small_map::SmallMap<String, Option<Text>>> {
    small_map::build(pairs)
}
pub fn release1(v: Vec<(String, Option<Text>)>) {
    drop(v)
}
pub fn build2(pairs: Vec<(String, String)>) -> Option<small_map::SmallMap<String, String>> {
    small_map::build(pairs)
}
pub fn release2(v: Vec<(String, String)>) {
    drop(v)
}
pub fn build3(pairs: Vec<(String, Text)>) -> Option<small_map::SmallMap<String, Text>> {
    small_map::build(pairs)
}
pub fn release3(v: Vec<(String, Text)>) {
    drop(v)
}
