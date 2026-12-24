use std::hint::black_box;
use tokio::sync::mpsc;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn exercise<T>(value: T, other: T) {
    let (tx, mut rx) = mpsc::channel(black_box(64));
    let _ = black_box(tx.try_send(value));
    let _ = black_box(tx.try_send(other));
    let _ = black_box(rx.try_recv());
    drop(black_box(tx));
}

fn main() {
    black_box(exercise::<msg::Msg> as fn(_, _));
    black_box(exercise::<msg::Mc> as fn(_, _));
    black_box(exercise::<msg::Mt> as fn(_, _));
    black_box(exercise::<msg::Mh> as fn(_, _));
    black_box(exercise::<msg::Mf> as fn(_, _));
    black_box(exercise::<msg::Mo> as fn(_, _));
    black_box(exercise::<msg::Me> as fn(_, _));
    black_box(exercise::<msg::Md> as fn(_, _));
    black_box(exercise::<msg::Mi> as fn(_, _));
    black_box(exercise::<msg::Mz> as fn(_, _));
    black_box(exercise::<msg::Mn> as fn(_, _));
    black_box(exercise::<msg::Mu> as fn(_, _));
    black_box(exercise::<msg::Ma> as fn(_, _));
    black_box(exercise::<msg::Mv> as fn(_, _));
    black_box(msg::make as fn(_, _) -> _);
    black_box(msg::release as fn(_));
}
