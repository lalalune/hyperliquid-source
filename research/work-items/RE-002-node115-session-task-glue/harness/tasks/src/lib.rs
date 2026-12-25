//! Tasks that own a connection. Only the machine code of their destructors is compared; nothing is run.
#![allow(dead_code)]
mod exchange;
mod follow;
mod limit;
mod parts;
mod session;
mod wire;
pub fn users() {
    parts::sockets();
    exchange::users();
    session::users();
    follow::users();
}
