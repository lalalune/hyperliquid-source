use std::future::Future;
use std::pin::Pin;
pub struct Inbox {
    end: mpsc::UnboundedReceiver<Bytes>,
    count: Arc<AtomicU64>,
    _extra: [u64; 2],
}
impl Inbox {
    async fn next(&mut self) -> Option<Bytes> {
        let item = self.end.recv().await;
        if item.is_some() {
            self.count.fetch_sub(1, Ordering::SeqCst);
        }
        item
    }
}
#[inline(never)]
// Opaque ABI boundary. Only the caller is compared.
fn encode(message: &Addressed, compress: bool, label: &str) -> Vec<u8> {
    black_box((message, compress, label));
    assert!(black_box(true));
    black_box(Vec::new())
}
#[no_mangle]
pub fn forward(
    mut inbox: Inbox,
    net: Arc<Network>,
    tasks: Counted<Task>,
    from: Address,
) -> Pin<Box<dyn Future<Output = ()>>> {
    Box::pin(async move {
        while let Some(bytes) = inbox.next().await {
            let out = codec::wrap(
                &Addressed {
                    from,
                    message: Message::Tx(bytes.clone()),
                },
                false,
                "consensus forward external tx",
            );
            publish(&net, out);
            let _ = tasks.send(Task::Bytes(bytes));
        }
    })
}
#[no_mangle]
pub fn more(
    a: Inbox,
    b: Counted<Task>,
    x: &mut Vec<Inbox>,
    y: &mut Vec<Counted<Task>>,
    v: &mut Vec<Message>,
    w: &mut Vec<Task>,
) {
    x.clear();
    y.clear();
    v.clear();
    w.clear();
    drop(a);
    drop(b)
}
#[no_mangle]
pub fn other(
    net: &Network,
    bytes: Bytes,
    key: &Key,
    item: &Addressed,
    flag: bool,
    label: &str,
) -> Vec<u8> {
    black_box((net, bytes, key));
    encode(item, flag, label)
}
pub fn run() {
    black_box(clean as fn(_));

    black_box(plain as fn(_, _));
    black_box((forward, more, other));
    black_box(forward as fn(_, _, _, _) -> _);
    black_box(more as fn(_, _, _, _, _, _));
    black_box(other as fn(_, _, _, _, _, _) -> _);
}
#[no_mangle]
pub fn plain(a: mpsc::UnboundedReceiver<Bytes>, b: &mut Vec<mpsc::UnboundedReceiver<Bytes>>) {
    b.clear();
    drop(a)
}

pub mod codec {

    use super::*;
    pub fn wrap(message: &Addressed, flag: bool, label: &str) -> Published {
        {
            let shared = Box::new(Shared {
                strong: 1.into(),
                weak: 1.into(),
                data: encode(message, flag, label),
            });
            Published::new(shared)
        }
    }
}

#[no_mangle]
pub fn clean(a: Box<Shared<Vec<u8>>>) {
    drop(a)
}
