fn make(s: String) -> std::pin::Pin<Box<dyn std::future::Future<Output=std::io::Result<Vec<std::net::SocketAddr>>> + Send>> {
    Box::pin(async move { tokio::net::lookup_host(s).await.map(Iterator::collect) })
}
