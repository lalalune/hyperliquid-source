pub fn channel() -> (tokio::sync::oneshot::Sender<String>,tokio::sync::oneshot::Receiver<String>) {
    tokio::sync::oneshot::channel()
}
pub fn close(tx: tokio::sync::oneshot::Sender<String>) { drop(tx); }
