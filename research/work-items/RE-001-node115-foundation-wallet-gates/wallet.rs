// Separate the common wallet operation from the dispatch code. The producer
// and sink are deliberately supplied by the offline test, including failures.
use backend::{Output, Sink, consume};
use std::sync::OnceLock;

#[derive(Debug)]
pub struct Inner(pub [u64; 3]);
pub static ON_DROP: OnceLock<fn(&mut Inner)> = OnceLock::new();

impl Drop for Inner {
    fn drop(&mut self) {
        dispose_inner(self)
    }
}

#[inline(never)]
fn dispose_inner(e: &mut Inner) {
    if let Some(f) = ON_DROP.get() {
        f(e)
    }
}

pub type Block = Result<[u8; 32], Inner>;

macro_rules! operation {
    ($module:ident, $before:expr, $between:expr) => {
        pub mod $module {
            use super::*;
            // Only the prefix through the last observed byte is modelled.
            #[repr(C)]
            #[derive(Default)]
            pub struct Payload {
                before: [u64; $before],
                pub field: u64,
                between: [u8; $between],
                pub flag: u8,
            }
            pub static PRODUCE: OnceLock<fn(&Payload) -> Block> = OnceLock::new();
            #[inline(never)]
            fn produce(p: &Payload) -> Block {
                PRODUCE.get().unwrap()(p)
            }
            pub fn apply(p: &Payload, sink: &Sink) -> Output {
                consume(sink, produce(p).unwrap())
            }
        }
    };
}
operation!(id87, 7, 20);
operation!(id91, 4, 20);
operation!(ida3, 13, 0);
operation!(ida8, 5, 20);
operation!(idae, 10, 0);
operation!(idb6, 10, 0);
operation!(idb7, 10, 0);
operation!(idb8, 8, 0);
operation!(idb9, 7, 1);
operation!(idbb, 7, 0);
operation!(idbc, 7, 20);
operation!(idc3, 5, 0);
operation!(idc4, 5, 0);
operation!(idc5, 4, 0);
operation!(idcb, 22, 0);
operation!(idcf, 4, 20);
operation!(idd1, 21, 5);
operation!(idd2, 4, 20);
operation!(idd3, 4, 21);
operation!(iddb, 4, 20);
operation!(idba, 8, 0);

pub mod fallback {
    use super::*;
    #[repr(C)]
    pub struct Temp {
        pub tag: Vec<u8>,
        pub block: [u8; 32],
        pub domain: u64,
        pub zeros: [u8; 24],
    }
    pub static PRODUCE: OnceLock<fn(&Temp) -> Block> = OnceLock::new();
    #[inline(never)]
    fn produce(p: &Temp) -> Block {
        PRODUCE.get().unwrap()(p)
    }
    pub fn apply(p: &Temp, sink: &Sink) -> Output {
        consume(sink, produce(p).unwrap())
    }
}
