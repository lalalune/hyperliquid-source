use chain::locus::sequence_element as element;
#[allow(dead_code)]
pub struct State<'a>(&'a mut u64, bool);
extern "Rust" {
    fn more(a: &mut State) -> Result<bool, usize>;
    fn value(a: &mut u64) -> Result<bool, usize>;
}
#[inline(never)]
fn pdl(a: &mut State) -> Result<Option<bool>, usize> {
    element(a, |s| unsafe { more(s) }, |s| unsafe { value(s.0) })
}
#[no_mangle]
pub fn use_pdl(a: &mut State) -> Result<Option<bool>, usize> {
    pdl(a)
}
