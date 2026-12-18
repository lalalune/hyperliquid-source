use serde::{Serialize, Serializer};

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// External boundary at GOT 0x64e4d08. The probe is never executed.
unsafe extern "Rust" {
    fn hex<'a>(out: &'a mut [u8], data: &[u8], flag: bool) -> &'a str;
}

struct Hash([u8; 32]);

#[allow(dead_code)]
enum Node {
    Leaf(Hash),
    Children(Vec<(u64, Node)>),
}

impl Serialize for Node {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Node::Children(c) => c.serialize(s),
            Node::Leaf(h) => {
                let mut buf = [0; 66];
                s.serialize_str(unsafe { hex(&mut buf, &h.0, false) })
            }
        }
    }
}

fn main() {
    std::hint::black_box(rmp_serde::to_vec::<Vec<(u32, u32)>> as *const ());
    std::hint::black_box(rmp_serde::to_vec::<Node> as *const ());
}
