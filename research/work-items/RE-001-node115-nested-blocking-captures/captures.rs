fn checkpoint_ref(hub: &u64, height: u64, path: Option<&str>) -> (String, u64) {
    (save::save(hub, height, path), height)
}
fn checkpoint(state: &State, path: Option<&str>) -> (String, u64) {
    let height = state.height;
    (save::save(&state.hub, height, path), height)
}
#[repr(C)]
pub struct State {
    start: [u64; 5],
    height: u64,
    #[cfg(not(wide_state))]
    gap: [u64; 539],
    #[cfg(wide_state)]
    gap: [u64; 905],
    hub: u64,
}
#[repr(C)]
pub struct Extra {
    mask: u64,
    more: [u64; 2],
}
#[repr(C)]
pub struct SliceCapture<'a> {
    state: &'a &'a State,
    path: &'a Option<&'a str>,
    more: &'a str,
}
#[repr(C)]
pub struct ExtraCapture<'a> {
    state: &'a &'a State,
    path: &'a Option<&'a str>,
    extra: &'a Extra,
}

#[inline(never)]
// The three work functions are opaque ABI witnesses. Only their callers are measured.
fn write_slice(data: &(&&State, &str)) {
    black_box(black_box(&data).0.height + data.1.len() as u64);
}
#[inline(never)]
fn write_extra(s: &State, a: u64, b: u64) -> [u64; 3] {
    black_box([s.height + a, a, b])
}
#[inline(never)]
fn write_direct(s: &State) -> [u64; 3] {
    black_box([s.height + 1; 3])
}
#[inline(never)]
fn outer_direct(s: &State, path: Option<&str>) -> ([u64; 3], (String, u64)) {
    let snap = checkpoint(s, path);
    let result = run_maybe_blocking(move || write_direct(s), 1, |work| block_in_place(work));
    (result, snap)
}
#[inline(never)]
fn outer_extra(c: ExtraCapture) -> ([u64; 3], (String, u64)) {
    let base = c.state;
    let path = c.path;
    let snap = checkpoint_ref(&base.hub, base.height, *path);
    let extras = c.extra;
    let s = *c.state;
    let [a, b] = extras.more;
    let result = run_maybe_blocking(move || write_extra(s, a, b), 1, |work| block_in_place(work));
    (result, snap)
}
#[inline(never)]
fn outer_slice(c: SliceCapture) -> (String, u64) {
    let base = c.state;
    let path = c.path;
    let snap = checkpoint_ref(&base.hub, base.height, *path);
    let m = c.state;
    let n = c.more;
    let data = (m, n);
    run_maybe_blocking(|| write_slice(&data), 1, |work| block_in_place(work));
    snap
}
#[inline(never)]
pub fn retain() {
    black_box(write_slice as fn(_));
    black_box(write_direct as fn(_) -> _);
    black_box(write_extra as fn(_, _, _) -> _);
    black_box(perform as fn(_, _) -> _);
    black_box(small as fn(_, _) -> _);
    black_box(compute as fn(_, _) -> _);
    black_box(borrowed::pair as fn(_, _, _) -> _);
    black_box(pack1::more as fn(_, _) -> _);

    black_box(keep_direct as fn(_, _) -> _);
    black_box(keep_extra as fn(_) -> _);
    black_box(keep_slice as fn(_) -> _);
}

#[inline(never)]
pub fn keep_direct(s: &State, path: Option<&str>) -> ([u64; 3], (String, u64)) {
    outer_direct(s, path)
}
#[inline(never)]
pub fn keep_extra(c: ExtraCapture) -> ([u64; 3], (String, u64)) {
    outer_extra(c)
}
#[inline(never)]
pub fn keep_slice(c: SliceCapture) -> (String, u64) {
    outer_slice(c)
}
