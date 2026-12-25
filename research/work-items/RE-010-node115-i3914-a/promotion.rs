//! Retained tag 95, stable occupied maps, normal-returning helper calls.
//! All words are offline values. No header is dereferenced here.
use node115_slice20_equal::{
    queue::{QueueKey, Rows},
    tag95_order::Ordered,
    tracker::{self, Identifier, IdentifierOps, SearchError},
};

pub type Record = [u8; 240];
pub type Header = [u64; 4];
pub const TREE: u64 = 1 << 63;

#[derive(Clone, Copy, Debug)]
pub enum Width {
    Long,
    Short,
}

pub trait Copies: IdentifierOps {
    fn clone_key(&mut self, source: &Record) -> Record;
    fn clone_queue(&mut self, width: Width, header: Header) -> Header;
    fn clone_tree(&mut self, width: Width, root: u64, height: u64) -> [u64; 3];
}

pub enum Exit {
    Miss,
    Unchanged,
    NullRoot(Width),
    Ready {
        original: Record,
        long: Header,
        short: Header,
    },
}

// Preserve the last checked pair, including the insertion. On promotion
// the last check is necessarily the post-write call.
struct Capture<'a, T>(&'a mut T, [u8; 64]);
impl<T: IdentifierOps> IdentifierOps for Capture<'_, T> {
    fn check(&mut self, pair: &[u8; 64]) -> bool {
        self.1 = *pair;
        self.0.check(pair)
    }
    fn short(&mut self, h: &mut [u8; 32], k: [u8; 20]) {
        self.0.short(h, k)
    }
    fn long(&mut self, h: &mut [u8; 32], k: [u8; 32]) {
        self.0.long(h, k)
    }
}

fn snapshot(bytes: &[u8], width: Width, ops: &mut impl Copies) -> Option<Header> {
    let h: Header =
        std::array::from_fn(|i| u64::from_le_bytes(bytes[8 * i..][..8].try_into().unwrap()));
    match h {
        [TREE, _, _, 0] => Some([TREE, 0, 0, 0]), // canonicalize unused height
        [TREE, 0, _, _] => None,
        [TREE, root, height, _] => {
            let [r, d, n] = ops.clone_tree(width, root, height);
            Some([TREE, r, d, n])
        }
        queue => Some(ops.clone_queue(width, queue)),
    }
}

/// Supply the initialized tag-95 representation of query (same key) and
/// a clone operation preserving the tag. NullRoot reports the fault edge
/// with the replacement already visible, before unwind.
pub fn update<'a>(
    image: &mut [u8],
    query: &QueueKey,
    key: Record,
    resolve: impl FnMut(usize) -> Option<&'a Ordered>,
    rows: Option<&mut Rows>,
    id: Identifier,
    ops: &mut impl Copies,
) -> Result<Exit, SearchError> {
    if key[..8] != 95u64.to_le_bytes() {
        return Err(SearchError::Image);
    }
    let Some(at) = tracker::tracker_record(image)? else {
        return Ok(Exit::Miss);
    };
    let mut capture = Capture(ops, [0; 64]);
    match tracker::update_retained(image, query, resolve, rows, id, &mut capture)? {
        None => return Ok(Exit::Miss),
        Some(false) => return Ok(Exit::Unchanged),
        Some(true) => {}
    }
    let pair = capture.1;
    let replacement = ops.clone_key(&key);
    image[at..at + 240].copy_from_slice(&replacement);
    let Some(long) = snapshot(&pair[..32], Width::Long, ops) else {
        return Ok(Exit::NullRoot(Width::Long));
    };
    let Some(short) = snapshot(&pair[32..], Width::Short, ops) else {
        return Ok(Exit::NullRoot(Width::Short));
    };
    Ok(Exit::Ready {
        original: key,
        long,
        short,
    })
}
