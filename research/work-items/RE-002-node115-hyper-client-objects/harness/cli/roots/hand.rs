//main: bb(hand as fn(_) -> _);
pub fn hand(s: tokio::net::TcpStream) -> BF<Result<(), hyper::Error>> { Box::pin(async move { let (_a, c) = hyper::client::conn::Builder::new().handshake::<_, Body>(s).await?; c.await }) }
