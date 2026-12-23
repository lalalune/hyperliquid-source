// MIT. Unlinked Rust imports represent call boundaries in the static probe.
// The tests supply synthetic implementations and never use node memory.
// dest, market, spot and dexes are addresses at the observed offsets. The
// consumer contract must preserve the live state and take ownership of event.
type Dex = [u8; 0x510];
#[repr(C)]
pub struct State<const N: usize> {
    lead: [u8; 128],
    spot: [u8; 16],
    view: [u8; 16],
    gap: [u8; N],
    dexes: Vec<Dex>,
    shared: [u8; 0x3c2],
    flag: u8,
    tail: u8,
}
#[cfg(spot)]
type Book = [u8; 16];
#[cfg(not(spot))]
type Book = Dex;
#[cfg(not(test))]
unsafe extern "Rust" {
    fn duplicate(it: &mut std::slice::Iter<'_, Side>) -> Side;
    fn update(book: &mut Book, value: &Inline, side: u8, shared: &mut [u8; 0x3c2]);
    fn query(book: &Book, index: u64, key: &[u8; 20]) -> [u64; 2];
    fn finish(book: &mut Book, side: u8, fill: &mut Inline);
    fn status(book: &Book, index: u64) -> u8;
    fn adjust(book: &mut Book, flag: u8, side: u8, fill: &mut Inline, shared: &mut [u8; 0x3c2]);
    fn discard(result: &mut MaybeUninit<u16>);
    fn accept(
        dest: *mut u8,
        event: Outgoing,
        market: *mut u8,
        spot: *mut u8,
        dexes: *const Vec<Dex>,
    );
}
#[inline(always)]
fn flush<const N: usize>(list: &mut Vec<Incoming>, dex: usize, s: &mut State<N>) {
    #[cfg(spot)]
    let _ = dex;
    for e in std::mem::take(list) {
        #[cfg(not(spot))]
        let book = &mut s.dexes[dex];
        #[cfg(not(spot))]
        unsafe {
            discard(&mut MaybeUninit::new(0x156))
        };
        #[cfg(spot)]
        let book = &mut s.spot;
        let mut enrich = |fill: &mut Inline, meta: &Metadata| {
            let side = meta.1[2];
            let user = fill.0[usize::from(side != 0)].user;
            unsafe {
                #[cfg(spot)]
                if status(book, fill.1) != 0 {
                    adjust(book, s.flag, side, fill, &mut s.shared);
                }
                #[cfg(optional)]
                {
                    let Inline(_, index, price, extra) = *fill;
                    let pending = if price == 0 {
                        None
                    } else {
                        let mut it = fill.0.iter();
                        let sides = std::array::from_fn(|_| duplicate(&mut it));
                        Some((sides, price, index, extra))
                    };
                    if let Some((sides, price, index, extra)) = pending {
                        let value = Inline(sides, price, index, extra);
                        update(book, &value, side, &mut s.shared);
                    }
                }
                #[cfg(not(optional))]
                if fill.2 != 0 {
                    let mut it = fill.0.iter();
                    let sides = std::array::from_fn(|_| duplicate(&mut it));
                    let value = Inline(sides, fill.2, fill.1, fill.3);
                    update(book, &value, side, &mut s.shared);
                }
                let result = query(book, fill.1, &user);
                finish(book, side, fill);
                result
            }
        };
        let out = project!(e, enrich);
        #[cfg(not(spot))]
        let market = s.dexes[dex].as_mut_ptr();
        #[cfg(not(spot))]
        unsafe {
            discard(&mut MaybeUninit::new(0x156))
        };
        #[cfg(spot)]
        let market = s.view.as_mut_ptr();
        let dest = if N == 0x1290 {
            s.gap.as_mut_ptr().wrapping_add(0x720)
        } else {
            &mut s.tail
        };
        unsafe {
            accept(dest, out, market, s.spot.as_mut_ptr(), &s.dexes);
        }
    }
}
macro_rules! variants {
    ($name:ident,$n:expr) => {
        #[cfg(spot)]
        #[unsafe(no_mangle)]
        pub fn $name(l: &mut Vec<Incoming>, s: &mut State<$n>) {
            flush(l, 0, s)
        }
        #[cfg(not(spot))]
        #[unsafe(no_mangle)]
        pub fn $name(l: &mut Vec<Incoming>, d: usize, s: &mut State<$n>) {
            flush(l, d, s)
        }
    };
}
variants!(low, 0x720);
variants!(high, 0x1290);
#[unsafe(no_mangle)]
pub fn expose_fill() -> unsafe fn(*mut Inline) {
    std::ptr::drop_in_place::<Inline>
}
