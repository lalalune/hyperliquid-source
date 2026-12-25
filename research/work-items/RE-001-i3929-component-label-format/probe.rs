#[repr(transparent)]
struct Label(*const u8);
// Every pointer refers to immutable static string data.
unsafe impl Sync for Label {}
#[used]
static TEXT: [Label; 13] = [
    Label("base".as_ptr()),
    Label("peri_base".as_ptr()),
    Label("infra".as_ptr()),
    Label("live".as_ptr()),
    Label("nexus".as_ptr()),
    Label("trade".as_ptr()),
    Label("nn".as_ptr()),
    Label("l1".as_ptr()),
    Label("node".as_ptr()),
    Label("peripheral".as_ptr()),
    Label("net_utils".as_ptr()),
    Label("db".as_ptr()),
    Label("evm_rpc".as_ptr()),
];
static LEN: [usize; 13] = [4, 9, 5, 4, 5, 5, 2, 2, 4, 10, 9, 2, 7];
unsafe fn build(x: &u8, sink: &mut &mut dyn std::fmt::Write) -> std::fmt::Result {
    let i = *x as usize;
    let s = std::str::from_utf8_unchecked(std::slice::from_raw_parts(
        TEXT.get_unchecked(i).0,
        *LEN.get_unchecked(i),
    ));
    let args = format_args!("{}", s);
    std::fmt::write(*sink, args)
}
fn main() {
    std::hint::black_box(build as *const ());
}
