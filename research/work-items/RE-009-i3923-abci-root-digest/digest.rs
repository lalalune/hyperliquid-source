use serde::{Serialize, Serializer};

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// External boundary at GOT 0x64e4d08. The probe is never executed.
unsafe extern "Rust" {
    fn hex<'a>(out: &'a mut [u8], data: &[u8], flag: bool) -> &'a str;
}

#[repr(transparent)]
struct Hash([u8; 32]);

#[allow(dead_code)]
#[repr(u8)]
enum Node {
    Leaf(Hash),
    Children(Vec<(u64, Node)>),
}

impl Serialize for Node {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let p = std::ptr::from_ref(self).cast::<u8>();
        // The repr(u8) tag precedes the aligned active field.
        if unsafe { p.read() } == 1 {
            let children = unsafe { &*p.add(8).cast::<Vec<(u64, Node)>>() };
            children.serialize(s)
        } else {
            let mut buf = [0; 66];
            let h = unsafe { &*p.add(1).cast::<Hash>() };
            s.serialize_str(unsafe { hex(&mut buf, &h.0, false) })
        }
    }
}
mod digest {
    pub fn hash(bytes: &[u8]) -> blake3::Hash {
        let mut h = blake3::Hasher::new();
        h.update(bytes);
        h.finalize()
    }
}
#[inline(never)]
fn root(n: &Node) -> [u8; 32] {
    let result = rmp_serde::to_vec(n);
    match result {
        Ok(v) => digest::hash(&v).into(),
        Err(_e) => [0; 32],
    }
}
mod cleanup {
    #[inline(never)]
    pub fn error_drop<T>() -> unsafe fn(*mut T) {
        std::ptr::drop_in_place::<T>
    }
}
fn main() {
    std::hint::black_box([
        root as *const (),
        std::ptr::drop_in_place::<std::io::Error> as *const (),
        cleanup::error_drop::<std::io::Error> as *const (),
    ]);
}
const _: () = {
    assert!(std::mem::size_of::<Node>() == 40);
    assert!(std::mem::size_of::<(u64, Node)>() == 48);
    assert!(std::mem::align_of::<Hash>() == 1);
    assert!(std::mem::align_of::<Vec<(u64, Node)>>() == 8);
};
