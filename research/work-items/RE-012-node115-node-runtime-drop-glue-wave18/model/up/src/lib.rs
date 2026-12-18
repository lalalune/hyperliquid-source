use std::rc::Rc;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
pub struct ShA(pub String);
pub struct ShB(pub Vec<u64>);
pub struct ShC(pub [String; 2]);
pub fn rel_a(x: Arc<ShA>) {
    drop(x)
}
pub fn rel_b(x: Arc<ShB>) {
    drop(x)
}
pub fn rel_c(x: Arc<ShC>) {
    drop(x)
}
pub struct Rc1(pub Box<dyn std::any::Any>);
pub fn rel_rc(x: Rc<Rc1>) {
    drop(x)
}
pub use tokio::sync::mpsc::*;
pub struct Msg(pub Arc<ShA>);
pub struct Msg2(pub Arc<ShA>, pub [u64; 2]);
pub struct Counted<T>(pub T, pub Arc<AtomicU64>);
pub fn rel_at(x: Arc<AtomicU64>) {
    drop(x)
}
pub fn ch1() -> (UnboundedSender<Msg>, UnboundedReceiver<Msg>) {
    unbounded_channel()
}
pub fn ch2() -> (UnboundedSender<Msg2>, UnboundedReceiver<Msg2>) {
    unbounded_channel()
}
pub fn ch3() -> (Sender<Msg>, Receiver<Msg>) {
    channel(10)
}
pub fn dr1(a: UnboundedSender<Msg>, b: UnboundedReceiver<Msg>) {
    drop(a);
    drop(b);
}
pub fn dr3(a: Sender<Msg>, b: Receiver<Msg>) {
    drop(a);
    drop(b);
}

#[repr(C)]
pub struct Numb<T>(pub std::num::NonZeroU32, pub u64, pub T);
pub fn ch4() -> (UnboundedSender<Numb<Arc<ShA>>>, UnboundedReceiver<Numb<Arc<ShA>>>) {
    unbounded_channel()
}
#[repr(C)]
pub struct Row40(pub [u64; 4], pub Arc<ShB>);
pub struct Batch(pub Vec<Row40>, pub [u64; 8]);
pub fn ch5() -> (UnboundedSender<Batch>, UnboundedReceiver<Batch>) {
    unbounded_channel()
}
pub fn dr4(a: UnboundedSender<Numb<Arc<ShA>>>, b: UnboundedReceiver<Numb<Arc<ShA>>>) {
    drop(a);
    drop(b);
}
pub fn dr5(a: UnboundedSender<Batch>, b: UnboundedReceiver<Batch>) {
    drop(a);
    drop(b);
}
pub struct ShU(pub Vec<u64>);
impl Drop for ShU {
    fn drop(&mut self) {
        if std::hint::black_box(false) {
            panic!()
        }
    }
}
pub fn rel_u(x: Arc<ShU>) {
    drop(x)
}
pub struct Row40u(pub [u64; 4], pub Arc<ShU>);
pub struct BatchU(pub Vec<Row40u>, pub [u64; 8]);
pub fn ch6() -> (UnboundedSender<BatchU>, UnboundedReceiver<BatchU>) {
    unbounded_channel()
}
pub fn dr6(a: UnboundedSender<BatchU>, b: UnboundedReceiver<BatchU>) {
    drop(a);
    drop(b);
}
