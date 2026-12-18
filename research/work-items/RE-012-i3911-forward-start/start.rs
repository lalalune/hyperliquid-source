use links_up::Links;
use messages::Task;
use std::hint::black_box;
use std::sync::{atomic::AtomicU64, Arc};
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
struct Input(UnboundedReceiver<Task>, Arc<AtomicU64>, &'static str);
struct Output(UnboundedSender<Task>, Arc<AtomicU64>, &'static str, usize);
#[repr(C)]
struct Replay(Links, [u64; 3]);
const _: () = {
    assert!(size_of::<Task>() == 64);
    assert!(size_of::<Input>() == 32);
    assert!(size_of::<Replay>() == 80);
    assert!(size_of::<Output>() == 40);
};
fn main() {
    black_box(start as *const ());
    black_box(std::ptr::drop_in_place::<Task> as *const ());
    black_box(std::ptr::drop_in_place::<Input> as *const ());
    black_box(std::ptr::drop_in_place::<Output> as *const ());
    black_box(std::ptr::drop_in_place::<Links> as *const ());
    black_box(std::ptr::drop_in_place::<UnboundedReceiver<Task>> as *const ());
    black_box(std::ptr::drop_in_place::<UnboundedSender<Task>> as *const ());
    black_box(links_up::kn as *const ());
    black_box(links_up::kf as *const ());
    black_box(links_up::kc as *const ());
}
#[inline(never)]
fn start(input: Input, replay: Replay) -> Input {
    #[cfg(not(flat))]
    let (output, result) = pair("forwarded in msg");
    #[cfg(flat)]
    let name = "forwarded in msg";
    #[cfg(flat)]
    let (tx, rx) = mpsc::unbounded_channel();
    #[cfg(flat)]
    let count = Arc::new(AtomicU64::new(0));
    #[cfg(flat)]
    let output = Output(tx, count.clone(), name, 5000);
    #[cfg(flat)]
    let result = Input(rx, count, name);
    launch::launch(
        "in_msg forwarder",
        Box::new(move || route(input, replay, output)),
    );
    result
}
// Put the forwarding loop on the FnOnce path. Only the constructor is compared.
#[inline(always)]
fn route(mut input: Input, replay: Replay, output: Output) {
    use std::sync::atomic::Ordering::Relaxed;
    while let Some(task) = input.0.blocking_recv() {
        input.1.fetch_sub(1, Relaxed);
        if let Task::Send(inner) = &task {
            if let messages::Outbound::Bytes(bytes) = &**inner {
                let frame = links_up::Frame::Plain(bytes.clone());
                replay.0.plain.counter.fetch_add(1, Relaxed);
                if let Err(err) = replay.0.plain.end.send(frame) {
                    drop(err);
                    replay.0.plain.counter.fetch_sub(1, Relaxed);
                }
            }
        }
        output.1.fetch_add(1, Relaxed);
        if let Err(err) = output.0.send(task) {
            drop(err);
            output.1.fetch_sub(1, Relaxed);
        }
    }
}

#[inline(always)]
fn pair(name: &'static str) -> (Output, Input) {
    let (tx, rx) = mpsc::unbounded_channel();
    let count = Arc::new(AtomicU64::new(0));
    (
        Output(tx, count.clone(), name, 5000),
        Input(rx, count, name),
    )
}
