// Independently authored native-layout size projections. MIT.
#![allow(dead_code)]
pub enum Layout {
    Static(u32, *const u8),
    StaticGroup(Vec<Layout>),
    Dynamic(u32, *const u8),
    DynamicGroup(Vec<Layout>),
    Array(Vec<Layout>),
}
#[inline(never)]
pub(crate) fn head(t: &Layout) -> u32 {
    match t {
        Layout::Static(n, _) => n * 32,
        Layout::StaticGroup(v) => v.iter().fold(0, |sum, c| sum + head(c)),
        Layout::Dynamic(..) | Layout::DynamicGroup(..) | Layout::Array(..) => 32,
    }
}
#[inline(never)]
pub(crate) fn tail(t: &Layout) -> u32 {
    match t {
        Layout::Static(..) | Layout::StaticGroup(..) => 0,
        Layout::Dynamic(n, _) => n * 32,
        Layout::DynamicGroup(v) => v.iter().fold(0, |sum, c| sum + head(c) + tail(c)),
        Layout::Array(v) => v.iter().fold(32, |sum, c| sum + head(c) + tail(c)),
    }
}
#[no_mangle]
pub fn sizes(t: &Layout) -> (u32,u32) { (head(t), tail(t)) }
