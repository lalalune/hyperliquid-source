use node115_certificate_caller::{OwnerEvent, Release, RetainedRow};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Mutex;

struct Recorder;
#[global_allocator]
static RECORD: Recorder = Recorder;
static LOG: Mutex<Option<Vec<Release>>> = Mutex::new(None);
unsafe impl GlobalAlloc for Recorder {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if let Some(events) = LOG.lock().unwrap().as_mut() {
            events.push(Release::Storage {
                address: p as u64,
                size: l.size(),
            });
        }
        System.dealloc(p, l)
    }
}

type Image = [u8; 872];
fn put(b: &mut Image, at: usize, x: usize) {
    b[at..at + 8].copy_from_slice(&x.to_le_bytes());
}
fn rows<T>(b: &mut Image, at: usize, bits: &mut usize) -> Rows<T> {
    let mut v = VecDeque::<([u8; 20], T)>::with_capacity((*bits & 1) * (at / 8 + 1));
    *bits >>= 1;
    put(b, at, v.capacity());
    put(b, at + 8, v.make_contiguous().as_ptr() as usize);
    Rows::Small(v)
}
fn qc(b: &mut Image, at: usize, bits: &mut usize) -> Qc {
    Qc(rows(b, at, bits), [0; 5], [0; 32])
}
fn block(b: &mut Image, at: usize, kind: usize, bits: &mut usize) -> Block {
    let v = Vec::with_capacity((*bits & 1) * 7);
    *bits >>= 1;
    put(b, at, v.capacity());
    put(b, at + 8, v.as_ptr() as usize);
    let p = at + 24;
    let parent = if kind == 0 {
        put(b, p, (1 << 63) + 1);
        Parent::Simple(qc(b, p + 8, bits))
    } else {
        let tc = Timeout(qc(b, p, bits), rows(b, p + 104, bits), 0);
        let opt = if kind == 1 {
            put(b, p + 144, (1 << 63) + 1);
            None
        } else {
            Some(qc(b, p + 144, bits))
        };
        Parent::Composite(Composite(tc, opt))
    };
    Block(v, parent, [0; 104])
}
fn main() {
    assert_eq!(std::mem::size_of::<Envelope>(), 856);
    let mut cases = 0;
    let mut negative = 0;
    for a in 0..3 {
        for c in 0..4 {
            let width = 2 + a + if c == 0 { 0 } else { 2 + c };
            for mut bits in 0..1 << width {
                let mut b = [0xa5; 872];
                let first = block(&mut b, 16, a, &mut bits);
                let proof = if c == 0 {
                    put(&mut b, 392, 1 << 63);
                    None
                } else {
                    Some((
                        block(&mut b, 392, c - 1, &mut bits),
                        qc(&mut b, 768, &mut bits),
                    ))
                };
                assert_eq!(bits, 0);
                let e = Envelope(first, proof);
                *LOG.lock().unwrap() = Some(Vec::with_capacity(16));
                drop(std::hint::black_box(e));
                let actual = LOG.lock().unwrap().take().unwrap();
                let project = |owner: &Image| {
                    let mut out = vec![];
                    RetainedRow {
                        owner,
                        descriptor: &[0; 50],
                    }
                    .expand_release(OwnerEvent::BlockContents, |x| out.push(x));
                    out
                };
                assert_eq!(project(&b), actual);
                b[16] ^= 1;
                assert_ne!(project(&b), actual);
                negative += 1;
                cases += 1;
            }
        }
    }
    println!("{cases} envelope drops matched, {negative} capacity corruptions detected");
}
