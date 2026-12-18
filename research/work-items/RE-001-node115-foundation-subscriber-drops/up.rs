use tokio::sync::mpsc;
pub type Payload = (std::sync::Arc<Vec<u8>>, std::time::Instant);
pub type Sender = mpsc::Sender<Payload>;
pub fn pair(n: usize) -> (Sender, mpsc::Receiver<Payload>) {
    mpsc::channel(n)
}
pub fn is_closed(s: Sender) -> bool {
    s.is_closed()
}
