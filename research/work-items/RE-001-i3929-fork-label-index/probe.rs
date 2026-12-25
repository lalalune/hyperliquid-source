#[repr(transparent)]
struct Label(*const u8);
// Every pointer refers to immutable static string data.
unsafe impl Sync for Label {}
#[used]
static TEXT: [Label; 25] = [
    Label("Frontier".as_ptr()),
    Label("Homestead".as_ptr()),
    Label("Dao".as_ptr()),
    Label("Tangerine".as_ptr()),
    Label("SpuriousDragon".as_ptr()),
    Label("Byzantium".as_ptr()),
    Label("Constantinople".as_ptr()),
    Label("Petersburg".as_ptr()),
    Label("Istanbul".as_ptr()),
    Label("MuirGlacier".as_ptr()),
    Label("Berlin".as_ptr()),
    Label("London".as_ptr()),
    Label("ArrowGlacier".as_ptr()),
    Label("GrayGlacier".as_ptr()),
    Label("Paris".as_ptr()),
    Label("Shanghai".as_ptr()),
    Label("Cancun".as_ptr()),
    Label("Prague".as_ptr()),
    Label("Osaka".as_ptr()),
    Label("Bpo1".as_ptr()),
    Label("Bpo2".as_ptr()),
    Label("Bpo3".as_ptr()),
    Label("Bpo4".as_ptr()),
    Label("Bpo5".as_ptr()),
    Label("Amsterdam".as_ptr()),
];
static LEN: [usize; 25] = [
    8, 9, 3, 9, 14, 9, 14, 10, 8, 11, 6, 6, 12, 11, 5, 8, 6, 6, 5, 4, 4, 4, 4, 4, 9,
];
unsafe fn build(x: &&u8) -> (*const u8, usize) {
    let i = **x as usize;
    let n = *LEN.get_unchecked(i);
    (TEXT.get_unchecked(i).0, n)
}
fn main() {
    std::hint::black_box(build as *const ());
}
