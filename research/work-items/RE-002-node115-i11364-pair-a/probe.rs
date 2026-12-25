struct UnwindDrop352([u64; 44]);
impl Drop for UnwindDrop352 {
    fn drop(&mut self) {
        release_352(self)
    }
}
#[inline(never)]
fn release_352(value: &mut UnwindDrop352) {
    if black_box(false) {
        panic!();
    }
    black_box(value);
}
struct Big376 {
    v: Vec<[u64; 4]>,
    inner: UnwindDrop352,
}
enum Box376OrArc {
    Boxed([u64; 4], Box<Big376>),
    Shared([u64; 4], Arc<ArcPayloadC>),
}

#[inline(never)]
fn keep_box376_or_arc(x: Box376OrArc) -> Box<dyn Any> {
    Box::new(x)
}

#[inline(never)]
pub fn hold_both() {
    drop(keep_box376_or_arc(Box376OrArc::Boxed(
        [0; 4],
        Box::new(Big376 {
            v: vec![[3; 4]],
            inner: UnwindDrop352([0; 44]),
        }),
    )));
    drop(keep_box376_or_arc(Box376OrArc::Shared(
        [0; 4],
        Arc::new(ArcPayloadC(vec![4; 6])),
    )));
}
