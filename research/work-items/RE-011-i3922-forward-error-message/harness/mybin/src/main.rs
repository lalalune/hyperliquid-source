use mylib::CFG;
use std::hint::black_box;
use std::sync::LazyLock;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub enum ForwardErr { Unexpected, UnableToSend, InvalidResponse }
impl ForwardErr {
    fn text(&self) -> &str {
        match self {
            ForwardErr::InvalidResponse => "Invalid transaction response.",
            _ => "Unable to send transaction.",
        }
    }
}
impl std::fmt::Display for ForwardErr {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(self.text())
    }
}
const CODE: u32 = 30000;
#[no_mangle]
#[inline(never)]
pub fn rpc_174c7b0(e: &ForwardErr, flag: bool) -> String {
    let msg = match e {
        ForwardErr::Unexpected => {
            let code: u32 = CODE;
            format!("Unexpected error (code={})", code)
        }
        other => other.to_string(),
    };
    let out = msg;
    if matches!(e, ForwardErr::Unexpected) || flag {
        LazyLock::force(&CFG);
    }
    out
}
#[inline(never)]
fn grow(v: &mut Vec<u64>, extra: &[u64]) { v.extend_from_slice(extra); }
fn main() {
    let mut v: Vec<u64> = black_box(Vec::new());
    grow(&mut v, black_box(&[1, 2, 3]));
    black_box(&v);
    let a = rpc_174c7b0(black_box(&ForwardErr::Unexpected), black_box(true));
    let b = rpc_174c7b0(black_box(&ForwardErr::InvalidResponse), black_box(false));
    let c = rpc_174c7b0(black_box(&ForwardErr::UnableToSend), black_box(false));
    black_box((a, b, c));
}
