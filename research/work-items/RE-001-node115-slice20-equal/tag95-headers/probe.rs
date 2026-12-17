#[path = "../../../../src/node115-slice20-equal/tag95_headers.rs"]
mod model;
unsafe extern "C" {
    fn compare(a: &model::State, b: &model::State) -> bool;
}
#[unsafe(no_mangle)]
pub extern "C" fn headers(a: &[u8;32], b: &[u8;32], entry: u64) -> bool {
    model::equal(a,b,entry,|x,y| unsafe { compare(x,y) })
}
