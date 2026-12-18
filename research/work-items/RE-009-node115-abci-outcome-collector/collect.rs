#[inline(never)]
fn gather<I: Iterator<Item = Bundle>>(it: I) -> Vec<Bundle> {
    it.collect()
}

#[inline(never)]
fn consume(rows: Rows, witness: &u64) -> Vec<Bundle> {
    gather(rows.enumerate().map(|(_index, (_key, bundle))| {
        // Model the pointer slot at +80 without attributing meaning to it.
        let _capture = witness;
        bundle
    }))
}

const _: () = {
    assert!(size_of::<Rows>() == 72);
    assert!(size_of::<Bundle>() == 56);
    assert!(size_of::<Item>() == 64);
};

fn main() {
    use std::hint::black_box;
    black_box(consume as fn(_, _) -> _);
    black_box(
        std::ptr::drop_in_place::<std::collections::vec_deque::IntoIter<(u64, Bundle)>>
            as *const (),
    );
    black_box(promote as fn(_) -> _);
    black_box(record as fn(_, _, _));
    // Keep RawVec's minimum capacity and allocator alignment branches live.
    black_box(Vec::<u8>::reserve as fn(_, _));
    black_box(Vec::<[u8; 2048]>::reserve as fn(_, _));
    black_box(Vec::<()>::reserve as fn(_, _));
    black_box(Vec::<Aligned>::reserve as fn(_, _));
    black_box(other_words as fn(_) -> _);
}

#[repr(align(64))]
struct Aligned([u8; 7]);
