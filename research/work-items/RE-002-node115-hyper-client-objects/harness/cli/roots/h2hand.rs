//main: bb(h2hand as fn(_) -> _);
pub fn h2hand(s: hyper_tls::MaybeHttpsStream<tokio::net::TcpStream>) -> BF<Result<(), hyper::Error>> { Box::pin(async move { let (_a, c) = hyper::client::conn::Builder::new().http2_only(true).handshake::<_, Body>(s).await?; c.await }) }
