// MIT. RE-006 #3915. Compiled with the payloads from book-event-release.
// The field names describe positions in this projection. Opaque words and
// spare bytes carry no inferred business types.
#[repr(C)]
pub struct Metadata(u64, [u8; 36]);
#[repr(C)]
pub struct Enriched(Inline, [u64; 2], Metadata);
#[repr(C)]
pub struct Single(Inline, [u64; 5]);
#[repr(C)]
pub struct Pending(Inline, Metadata);
pub enum Detailed {
    Shift(u64, Shifted),
    Plain(Payload, [u64; 13]),
    None,
}
#[repr(C)]
pub struct Description(Names, [u64; 5]);
#[repr(C)]
pub struct Remaining(Store, u64);
pub enum Incoming {
    Small([u64; 9]),
    Nested(Detailed),
    Text(Description),
    Many(Vec<Entry>),
    Single(Single),
    Event(Event),
    Pending(Pending),
    // As in book-event-release, PhantomPinned controls destructor codegen.
    Ready(Enriched, std::marker::PhantomPinned),
    Saved(Remaining),
}
pub enum Outgoing {
    Small([u64; 9]),
    Nested(Detailed),
    Text(Description),
    Many(Vec<Entry>),
    Single(Single),
    Event(Event),
    Ready(Enriched),
    Saved(Remaining),
}

macro_rules! project {
    ($event:expr, $f:ident) => {{
        use Incoming as I;
        use Outgoing as O;
        match $event {
            I::Small(a) => O::Small(a),
            I::Nested(a) => O::Nested(a),
            I::Text(a) => O::Text(a),
            I::Many(a) => O::Many(a),
            I::Single(x) => O::Single(x),
            I::Event(a) => O::Event(a),
            I::Pending(Pending(mut row, meta)) => {
                let pair = $f(&mut row, &meta);
                O::Ready(Enriched(row, pair, meta))
            }
            I::Ready(a, _) => O::Ready(a),
            I::Saved(a) => O::Saved(a),
        }
    }};
}

#[cfg(test)]
fn convert(event: Incoming, enrich: impl FnOnce(&mut Inline, &Metadata) -> [u64; 2]) -> Outgoing {
    project!(event, enrich)
}

// Model only the phases around the move. These imports remain unresolved.
// No probe linked against them runs.
#[cfg(not(test))]
unsafe extern "Rust" {
    fn enrich(row: &mut Inline, meta: &Metadata) -> [u64; 2];
    fn accept(row: Outgoing, state: &mut u64);
    fn before(state: &mut u64);
}
#[cfg(not(test))]
#[unsafe(no_mangle)]
pub fn dispatch(mut list: Vec<Incoming>, state: &mut u64) {
    for event in std::mem::take(&mut list) {
        // SAFETY: the static probe requires Rust implementations with the
        // declared signatures. Host tests exercise convert separately.
        unsafe {
            before(state);
            let result = project!(event, enrich);
            before(state);
            accept(result, state);
        }
    }
}
#[unsafe(no_mangle)]
pub fn drop_input() -> unsafe fn(*mut Incoming) {
    std::ptr::drop_in_place::<Incoming>
}
#[unsafe(no_mangle)]
pub fn drop_output() -> unsafe fn(*mut Outgoing) {
    std::ptr::drop_in_place::<Outgoing>
}

#[cfg(test)]
mod tests {
    use super::*;
    fn side() -> Side {
        Side(
            2,
            [0; 36],
            MaybeUninit::uninit(),
            [0; 72],
            ManuallyDrop::new(Storage(0, MaybeUninit::uninit(), MaybeUninit::uninit())),
            [0; 136 - DELTA],
        )
    }
    fn row(dir: Flag) -> Inline {
        Inline(dir, [0; 6 - DELTA / 8], side(), side(), [0; DELTA / 8])
    }
    #[test]
    fn boundaries() {
        assert_eq!(size_of::<Inline>(), 648 - 2 * DELTA);
        for n in [
            size_of::<Incoming>(),
            size_of::<Outgoing>(),
            size_of::<Option<Incoming>>(),
            size_of::<Option<Outgoing>>(),
        ] {
            assert_eq!(n, 712 - 2 * DELTA);
        }
        assert_eq!(std::mem::offset_of!(Enriched, 1), size_of::<Inline>());
        assert_eq!(std::mem::offset_of!(Enriched, 2), size_of::<Inline>() + 16);
        assert_eq!(std::mem::offset_of!(Pending, 1), size_of::<Inline>());
    }
    #[test]
    fn insert_pair() {
        let e = Incoming::Pending(Pending(row(Flag::A), Metadata(u64::MAX, [73; 36])));
        let result = convert(e, |r, m| {
            r.0 = Flag::B;
            [0, m.0]
        });
        let Outgoing::Ready(Enriched(Inline(Flag::B, ..), p, Metadata(k, t))) = result else {
            panic!()
        };
        assert_eq!(p, [0, u64::MAX]);
        assert_eq!(k, u64::MAX);
        assert_eq!(t, [73; 36]);
    }
    #[test]
    fn unshifted() {
        let e = Incoming::Ready(
            Enriched(row(Flag::A), [5, 6], Metadata(7, [8; 36])),
            std::marker::PhantomPinned,
        );
        let result = convert(e, |_, _| panic!());
        assert!(matches!(
            result,
            Outgoing::Ready(Enriched(Inline(Flag::A, ..), [5, 6], Metadata(7, _)))
        ));
        let e = Incoming::Saved(Remaining(Store::Queue(VecDeque::new()), u64::MAX));
        assert!(matches!(
            convert(e, |_, _| panic!()),
            Outgoing::Saved(Remaining(_, u64::MAX))
        ));
    }
}
