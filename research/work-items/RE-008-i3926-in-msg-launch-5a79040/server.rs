use std::sync::{atomic::AtomicU64, Arc};
#[repr(C)]
pub struct Input {
    end: mpsc::UnboundedReceiver<Task>,
    counter: Arc<AtomicU64>,
    name: &'static str,
}
#[repr(C)]
pub struct Output<T> {
    end: mpsc::UnboundedSender<T>,
    counter: Arc<AtomicU64>,
    name: &'static str,
    param: usize,
}
#[repr(C)]
pub struct Links {
    numbered: Output<Numbered<Frame>>,
    plain: Output<Frame>,
}
extern "Rust" {
    fn spawn(name: &'static str, work: Box<dyn FnOnce() + Send>);
}
#[no_mangle]
pub fn forward(input: Input, links: Links) -> Input {
    let (out, incoming) = channel("forwarded in msg", 5000);
    launch(input, links, out);
    incoming
}
#[inline(never)]
fn retain<T>(a: T, b: &mut Vec<T>, c: &mut Option<T>) {
    b.clear();
    *c = None;
    drop(a);
}
fn main() {
    black_box(forward as fn(_, _) -> _);
    black_box(retain::<Input> as fn(_, _, _));
    black_box(retain::<Links> as fn(_, _, _));
    black_box(retain::<Output<Task>> as fn(_, _, _));
    black_box(retain::<mpsc::UnboundedSender<Task>> as fn(_, _, _));
    black_box(retain::<mpsc::UnboundedReceiver<Task>> as fn(_, _, _));
}

#[inline(always)]
fn channel(name: &'static str, param: usize) -> (Output<Task>, Input) {
    let (tx, rx) = mpsc::unbounded_channel();
    let counter = Arc::new(AtomicU64::new(0));
    (
        Output {
            end: tx,
            counter: counter.clone(),
            name,
            param,
        },
        Input {
            end: rx,
            counter,
            name,
        },
    )
}

#[inline]
fn launch(input: Input, links: Links, out: Output<Task>) {
    let work = move || {
        black_box((&input, &links, &out));
    };
    unsafe { spawn("in_msg forwarder", Box::new(work)) };
}
