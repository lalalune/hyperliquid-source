use tiny_keccak::{Hasher, Keccak};
fn label(input: &[u8]) -> [u8; 32] {
    let mut id = [0; 32];
    let mut h = Keccak::v256();
    h.update(input);
    h.finalize(&mut id);
    id
}
#[repr(C)]
struct Registration<'a> {
    network: &'a Network,
    id: &'a [u8; 32],
    sequence: &'a u64,
    tag: &'a (u64, &'static str),
}
#[no_mangle]
pub fn forward(
    mut rx: Input,
    net: Arc<Network>,
    frames: Pair<Frame>,
    buffers: (Output<Timed>, Output<Bytes>),
    mut seq: u64,
) -> Pin<Box<dyn Future<Output = ()>>> {
    Box::pin(async move {
        while let Some(value) = rx.next().await {
            #[cfg(test)]
            let now = receive_clock();
            #[cfg(not(test))]
            let now = chrono::Utc::now().naive_utc();
            let bytes = Arc::new(value);
            let id = label(&bytes);
            let tag = (0, "tx_hash_to_seq_num insert");
            let event = Registration {
                network: &net,
                id: &id,
                sequence: &seq,
                tag: &tag,
            };
            register(&net.profile[0], event, false);
            seq = seq.saturating_add(1);
            frames.get().send(Frame::Plain(bytes.clone()));
            let stamp = now
                .checked_add_signed(const { Duration::milliseconds(70) })
                .unwrap_or(NaiveDateTime::MAX);
            timed(&buffers).send(Timed { stamp, bytes });
        }
    })
}
pub fn run() {
    black_box(forward as fn(_, _, _, _, _) -> _);
}
impl<T> Pair<T> {
    fn get(&self) -> &Output<T> {
        &self.plain
    }
}
fn timed(pair: &(Output<Timed>, Output<Bytes>)) -> &Output<Timed> {
    &pair.0
}
