// MIT. Replacement for project! in the journal tail comparison.
// With final_word, the last four bytes are input data. Without it,
// Metadata has the same size and those bytes are padding.
#[cfg(final_word)]
#[repr(C)]
pub struct Metadata(u64, u8, u8, u8, [u8; 33], u32);
#[cfg(not(final_word))]
#[repr(C)]
pub struct Metadata(u64, u8, u8, u8, [u8; 33]);
const _: () = {
    assert!(size_of::<Metadata>() == 48);
    assert!(std::mem::offset_of!(Metadata, 4) == 11);
    assert!(std::mem::offset_of!(Enriched, 2) == 664 - 2 * DELTA);
};

macro_rules! project {
    ($event:expr, $f:ident) => {{
        use Incoming as I;
        use Outgoing as O;
        match $event {
            I::Small(a) => O::Small(a),
            I::Nested(a) => O::Nested(a),
            I::Text(a) => O::Text(a),
            I::Many(a) => O::Many(a),
            #[cfg(spot)]
            I::Single(Single(x, y)) => O::Single(Single(x, y)),
            #[cfg(perp)]
            I::Single(x) => O::Single(x),
            I::Event(a) => O::Event(a),
            #[cfg(all(spot, final_word))]
            I::Pending(Pending(mut row, Metadata(i, a, b, c, d, e))) => {
                let meta = Metadata(i, a, b, c, d, e);
                let pair = $f(&mut row, &meta);
                O::Ready(Enriched(row, pair, meta))
            }
            #[cfg(all(spot, not(final_word)))]
            I::Pending(Pending(mut row, Metadata(i, a, b, c, d))) => {
                let meta = Metadata(i, a, b, c, d);
                let pair = $f(&mut row, &meta);
                O::Ready(Enriched(row, pair, meta))
            }
            #[cfg(all(perp, final_word))]
            I::Pending(Pending(mut row, Metadata(i, a, b, c, ref d, e))) => {
                let pair = $f(&mut row, c);
                O::Ready(Enriched(row, pair, Metadata(i, a, b, c, *d, e)))
            }
            #[cfg(all(perp, not(final_word)))]
            I::Pending(Pending(mut row, Metadata(i, a, b, c, ref d))) => {
                let pair = $f(&mut row, c);
                O::Ready(Enriched(row, pair, Metadata(i, a, b, c, *d)))
            }
            #[cfg(split_ready)]
            I::Ready(Enriched(r, [x, y], Metadata(i, a, b, c, d)), _) => {
                O::Ready(Enriched(r, [x, y], Metadata(i, a, b, c, d)))
            }
            #[cfg(not(split_ready))]
            I::Ready(a, _) => O::Ready(a),
            #[cfg(spot)]
            I::Saved(Remaining(a, b)) => O::Saved(Remaining(a, b)),
            #[cfg(perp)]
            I::Saved(a) => O::Saved(a),
        }
    }};
}

#[test]
fn preserve_metadata() {
    for ready in [false, true] {
        let mut tail = [0x5a; 33];
        tail[0] = 0;
        tail[32] = 255;
        #[cfg(final_word)]
        let m = Metadata(u64::MAX, 7, 9, 1, tail, 0xdeadbeef);
        #[cfg(not(final_word))]
        let m = Metadata(u64::MAX, 7, 9, 1, tail);
        let input = if ready {
            Incoming::Ready(Enriched(fill(5), [21, 22], m), std::marker::PhantomPinned)
        } else {
            Incoming::Pending(Pending(fill(5), m))
        };
        let enrich = |_: &mut Inline, _| {
            assert!(!ready);
            [23, 24]
        };
        let Outgoing::Ready(Enriched(row, pair, result)) = project!(input, enrich) else {
            panic!("lost record");
        };
        assert_eq!(pair, if ready { [21, 22] } else { [23, 24] });
        assert_eq!(result.0, u64::MAX);
        assert_eq!((result.1, result.2, result.3), (7, 9, 1));
        assert_eq!(result.4, tail);
        #[cfg(final_word)]
        assert_eq!(result.5, 0xdeadbeef);
        drop(row);
        assert_eq!(DROPS.with_borrow_mut(std::mem::take), [5, 6]);
    }
}
