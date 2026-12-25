pub fn ub() -> (tokio::sync::mpsc::UnboundedSender<String>, tokio::sync::mpsc::UnboundedReceiver<String>) { tokio::sync::mpsc::unbounded_channel() }
pub fn b(n: usize) -> (tokio::sync::mpsc::Sender<String>, tokio::sync::mpsc::Receiver<String>) { tokio::sync::mpsc::channel(n) }
