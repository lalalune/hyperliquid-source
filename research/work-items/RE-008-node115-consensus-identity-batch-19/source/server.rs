//! Model of the function that starts one server connection in node #115. MIT.
//! Types, names and async bodies are stand-ins. They only reproduce the layout of the spawned future.
pub mod types {
    use std::sync::Arc;

    /// Words that stay alive across one suspension in the named stand-in.
    pub const SESSION: usize = 58;
    pub const KEPT: usize = 12;
    pub const REPORT: usize = 18;
    pub type Peer = std::net::SocketAddr;
    pub type Handle = Arc<Shared>;

    /// 152 bytes with a drop implementation.
    pub struct Stream { pub buffer: Vec<u8>, pub words: [u64; 16] }
    impl Drop for Stream {
        #[inline(never)]
        fn drop(&mut self) { std::hint::black_box(&self.words); }
    }
    /// 32 bytes with a drop implementation.
    pub struct Name { pub words: [u64; 4] }
    impl Drop for Name {
        #[inline(never)]
        fn drop(&mut self) { std::hint::black_box(&self.words); }
    }
    pub struct Shared { pub state: std::sync::Mutex<Vec<u64>> }
}

pub mod connection {
    use crate::{report::pause, types::*};

    pub async fn connection(peer: Peer, stream: Stream, shared: Handle, a: u64, b: u64, c: u64) -> u64 {
        let kept: [u64; KEPT] = std::hint::black_box([a; KEPT]);
        let n = session(stream, peer, shared, a, b, c).await;
        pause(&kept).await;
        kept[0] + n
    }
    async fn session(stream: Stream, peer: Peer, shared: Handle, a: u64, b: u64, c: u64) -> u64 {
        let buffer: [u64; SESSION] = std::hint::black_box([b; SESSION]);
        pause(&buffer).await;
        a + c + peer.port() as u64 + stream.words[0] + shared.state.lock().unwrap().len() as u64
    }
}

pub mod report {
    use crate::types::*;
    use std::future::Future;

    #[inline(never)]
    pub async fn pause<T>(value: &T) {
        std::hint::black_box(value);
        tokio::task::yield_now().await
    }
    async fn report<F: Future>(work: F) -> F::Output {
        let fields: [u64; REPORT] = std::hint::black_box([0; REPORT]);
        let out = work.await;
        std::hint::black_box(&fields);
        out
    }
    pub async fn limited<F: Future>(peer: &Peer, shared: &Handle, name: &Name, work: F) -> F::Output {
        std::hint::black_box((peer, shared, name));
        report(work).await
    }
}

pub mod serve {
    use crate::{connection::connection, report::limited, types::*};

    /// Runs one connection as its own task. The task keeps its own handle on the shared state.
    #[inline(never)]
    pub fn serve(stream: Stream, peer: Peer, a: u64, b: u64, name: Name, c: u64, shared: Handle) {
        let kept = shared.clone();
        let work = connection(peer, stream, shared, a, b, c);
        tokio::spawn(async move {
            let out = limited(&peer, &kept, &name, work).await;
            std::hint::black_box(out);
        });
    }
}

/// Fillers. Their sizes decide which tokio generics share a codegen unit with `serve`.
macro_rules! filler {
    ($($module:ident: $($name:ident $($value:literal)+),+;)+) => {
        $(pub mod $module {
            $(#[inline(never)]
            pub fn $name(x: &mut [u64; 8]) { $(x[$value % 8] ^= std::hint::black_box($value);)+ })+
        })+
    };
}
filler! {
    one: f 1 2 3 4 5 6 7 8, g 1 2 3 4 5 6 7 8, h 1 2 3 4 5 6 7 8;
    two: f 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30;
    three: f 1 2, g 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30;
    four: f 1 2, g 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30;
}
