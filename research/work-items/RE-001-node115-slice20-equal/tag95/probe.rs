#[path = "../../../../src/node115-slice20-equal/tag95.rs"]
mod model;
unsafe extern "C" {
    fn nested(a: &[u8;32], b: &[u8;32]) -> bool;
}
#[unsafe(no_mangle)]
pub extern "C" fn dispatch(a: &[u8;32], b: &[u8;32]) -> bool {
    model::equal(a,b,|x,y| unsafe { nested(x,y) })
}
