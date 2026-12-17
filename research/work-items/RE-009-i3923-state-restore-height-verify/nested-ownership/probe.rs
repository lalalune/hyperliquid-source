#[allow(dead_code)]
#[path = "../../../../src/node115-abci/src/state/restore.rs"]
mod restore;
use restore::{DecoderDiagnostics, DecoderError, NestedStorage};
use std::cell::Cell;
thread_local! {static ROW:Cell<[u64;6]>=const {Cell::new([0;6])};}
struct Trace;
impl DecoderDiagnostics for Trace {
    type Error = ();
    fn detail(_: &DecoderError) -> String {
        String::new()
    }
    fn wrap(_: String) {}
    fn other_header(handle: u64) -> [u64; 3] {
        assert_eq!(handle, 8192);
        [1, ROW.get()[1], 0]
    }
    fn drop_nested(e: &DecoderError) {
        e.dispose_nested::<Self>()
    }
    fn release(h: u64, n: u64) {
        Self::release_data(h, n, 0)
    }
}
impl NestedStorage for Trace {
    fn object(base: u64) -> [u64; 2] {
        assert_eq!(base, 12288);
        [16384, 20480]
    }
    fn layout(table: u64) -> [u64; 3] {
        assert_eq!(table, 20480);
        let [_, _, f, n, a, _] = ROW.get();
        [f, n, a]
    }
    fn destroy(f: u64, d: u64) {
        print!("drop:{f}:{d}|");
        if ROW.get()[5] != 0 {
            panic!("drop")
        }
    }
    fn release_data(h: u64, n: u64, flags: u32) {
        print!("free:{h}:{n}:{flags}|")
    }
}
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let row = std::array::from_fn(|_| fields.next().unwrap().parse().unwrap());
        ROW.set(row);
        let e = if row[0] == 2 {
            DecoderError::Other(8192)
        } else {
            DecoderError::Rmp([row[0], row[1], 0, 0])
        };
        println!(
            "{}",
            if std::panic::catch_unwind(|| e.convert::<Trace>("cp")).is_err() {
                "resume"
            } else {
                "ok"
            }
        );
    }
}
