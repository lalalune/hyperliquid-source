use std::hint::black_box;

#[inline(never)]
pub fn retain() {
    black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(*mut std::io::Error));
    black_box(launch as fn(worker::Capture));
    black_box(launch2 as fn(worker::Capture));
}

#[inline(never)]
fn launch(c: worker::Capture) {
    let j = tokio::task::spawn_blocking(worker::make_point(c));
    black_box(j);
}

#[inline(never)]
fn launch2(c: worker::Capture) {
    let j = tokio::task::spawn_blocking(worker::make_point(c));
    black_box(j);
}
