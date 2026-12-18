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

// Retain the two independent row instantiations from the adjacent quorum probe.
#[derive(Serialize)]
pub struct Row0 {
    pub h: [u8; 24],
    pub a: Vec<u32>,
    pub b: (String, String),
}
#[derive(Serialize)]
pub struct Row1 {
    pub h: [u8; 24],
    pub a: Vec<u32>,
    pub b: (String, String),
}
#[derive(Serialize)]
pub struct Wrap {
    pub r0: Vec<(u64, Row0)>,
    pub r1: Vec<(u64, Row1)>,
}

fn main() {
    std::hint::black_box(rmp_serde::to_vec::<Node> as *const ());
    let w = std::hint::black_box(Wrap {
        r0: Vec::new(),
        r1: Vec::new(),
    });
    println!("{}", rmp_serde::to_vec_named(&w).unwrap().len());
    println!("{}", rmp_serde::to_vec(&w).unwrap().len());
}
