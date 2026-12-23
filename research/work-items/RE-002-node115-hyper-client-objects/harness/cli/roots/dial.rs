//main: bb(dial as fn(_, _) -> _);
fn dial(socket: tokio::net::TcpSocket, addr: std::net::SocketAddr) -> BF<std::io::Result<tokio::net::TcpStream>> { Box::pin(socket.connect(addr)) }
