//main: bb(chan as fn(_, _) -> _);
pub fn chan(a: String, b: u64) -> (tokio::sync::mpsc::UnboundedSender<(String, u64)>, BF<Option<(String, u64)>>) { let (t, mut r) = tokio::sync::mpsc::unbounded_channel(); let _ = t.send((a, b)); (t, Box::pin(async move { r.recv().await })) }
