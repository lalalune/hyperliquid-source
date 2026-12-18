// Static poll and destruction probe. No network operations are implemented.
// The extra owners at the end keep the channel destructors out of line.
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
pub enum Key {
    Name(&'static str),
    Field(u64, u64),
}
#[inline(never)]
#[track_caller]
fn scope(lock: &[u64; 8], args: (&Network, Bytes, &Key), exempt: bool) {
    black_box((lock, &args, exempt, Location::caller()));
    assert!(black_box(true));
}
#[inline(never)]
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
            let out = Arc::new(encode(
                &Addressed {
                    message: Message::Tx(bytes.clone()),
                    from,
                },
                false,
                "consensus forward external tx",
            ));
            let key = Key::Name("forward_external_txs");
            scope(&net.lock, (&net, out, &key), false);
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
    scope(&net.lock, (net, bytes, key), flag);
    encode(item, flag, label)
}
pub fn run() {
    black_box(plain as fn(_, _));
    black_box(forward as fn(_, _, _, _) -> _);
    black_box(more as fn(_, _, _, _, _, _));
    black_box(other as fn(_, _, _, _, _, _) -> _);
}
#[no_mangle]
pub fn plain(a: mpsc::UnboundedReceiver<Bytes>, b: &mut Vec<mpsc::UnboundedReceiver<Bytes>>) {
    b.clear();
    drop(a)
}
