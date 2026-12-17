use chain::locus::sequence_element as element;
#[allow(dead_code)]
pub struct State<'a>(&'a mut u64, bool);
extern "Rust" {
    fn more(a: &mut State) -> Result<bool, usize>;
    fn value(a: &mut u64) -> Result<Msc, usize>;
}
#[inline(never)]
fn msc(a: &mut State) -> Result<Option<Msc>, usize> {
    element(a, |s| unsafe { more(s) }, |s| unsafe { value(s.0) })
}
#[no_mangle]
pub fn use_msc(a: &mut State) -> Result<Option<Msc>, usize> {
    msc(a)
}
type Msc = (Option<Vec<u64>>, [u64; 5]);
