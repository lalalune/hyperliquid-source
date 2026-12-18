#[inline(never)]
fn consume(c: &mut Core) {
    set(c, Stage::Consumed)
}
#[inline(always)]
fn set(c: &mut Core, next: Stage) {
    let _restore = ctx::Guard::new(c.id[if cfg!(neighbor) { 0 } else { 1 }] as u64);
    c.stage = next;
}
fn main() {
    keep();
    black_box(consume as fn(_));
}
