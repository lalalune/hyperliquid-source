//! MIT. Compile-only #115 registration call site. External calls require real
//! target contracts. Opaque arrays describe offsets, not full state sizes.
extern crate base;
use std::collections::BTreeSet;
#[repr(u16)]
pub enum Error {
    Other = 0,
    Wide([u128; 6]) = 417,
}
#[repr(C)]
pub struct Context {
    prefix: [u8; 128],
    spot: [u64; 11],
    state: [u64; 64],
}
#[repr(C)]
pub struct Row(
    String,
    String,
    u64,
    BTreeSet<u64>,
    BTreeSet<Key>,
    std::cell::Cell<()>,
);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Key(u64);
pub struct Request(pub Pair);
pub struct Pair(pub String, pub String);
#[repr(C)]
pub struct Pending(Row, u64, u64);
#[repr(C)]
pub struct Details(String, u64, String, u64, String, String, [u64; 5]);
pub enum Event {
    Created(ManuallyDrop<Details>),
    Other(u64),
    Question(ManuallyDrop<Row>, u64),
    Last(u64),
}
#[repr(u64)]
pub enum Record {
    Huge([u64; 88]) = 0,
    Event(Event) = 7,
}

const _: () = assert!(size_of::<Event>() == 152 && size_of::<Record>() == 712);
use std::mem::ManuallyDrop;
// SAFETY: The active payload is initialized. Only this destructor drops it,
// once, and ManuallyDrop prevents a second field drop on normal or panic exit.
impl Drop for Event {
    #[inline(always)]
    fn drop(&mut self) {
        match self {
            Self::Question(x, _) => unsafe { ManuallyDrop::drop(x) },
            Self::Created(x) => unsafe { ManuallyDrop::drop(x) },
            _ => {}
        }
    }
}
unsafe extern "Rust" {
    fn validate(
        state: &[u64; 64],
        fallback: u64,
        pair: Request,
        spot: &[u64; 11],
    ) -> Result<Pending, Error>;
    fn apply(state: &mut [u64; 64], p: Pending) -> (u64, Row);
    fn process_inner(v: Vec<Record>, c: &mut Context);
}
#[inline(never)]
fn process(v: Vec<Record>, c: &mut Context) {
    unsafe { process_inner(v, c) }
}
#[unsafe(no_mangle)]
pub fn expose() -> *const () {
    process as *const ()
}
#[inline(never)]
fn create(
    c: &mut Context,
    fallback: u64,
    input: &mut std::mem::ManuallyDrop<Request>,
) -> Result<u64, Error> {
    // Only forward calls create. It gives up its input exactly once.
    let p = unsafe {
        validate(
            &c.state,
            fallback,
            std::mem::ManuallyDrop::take(input),
            &c.spot,
        )
    }?;

    finish(c, p)
}
#[inline]
fn finish(c: &mut Context, p: Pending) -> Result<u64, Error> {
    let (id, row) = unsafe { apply(&mut c.state, p) };
    let row = std::mem::ManuallyDrop::new(row);
    let mut v = Vec::<Record>::new();

    // The singleton array owns this row on unwind. No other drop runs
    // for the ManuallyDrop local. reserve forgets the guard on success
    // and the move into the record below is then the sole ownership transfer.
    reserve(
        &mut v,
        [Event::Question(unsafe { std::ptr::read(&row) }, id)].into_iter(),
    );
    let item = Record::Event(Event::Question(row, id));
    unsafe {
        // reserve established space for one more element. No call since
        // then can have changed the vector. Publish the length after the write.
        let len = v.len();
        v.as_mut_ptr().add(len).write(item);
        v.set_len(len.wrapping_add(1));
    }
    process(v, c);
    Ok(id)
}

#[unsafe(no_mangle)]
pub fn forward(c: &mut Context, fallback: u64, pair: Request) -> Result<u64, Error> {
    create(c, fallback, &mut std::mem::ManuallyDrop::new(pair))
}
// Do not use the guard after success.
#[inline(always)]
fn reserve(v: &mut Vec<Record>, g: std::array::IntoIter<Event, 1>) {
    v.reserve(1);
    std::mem::forget(g);
}
const _: () = assert!(
    size_of::<Row>() == 104
        && size_of::<Pending>() == 120
        && size_of::<Request>() == 48
        && size_of::<Result<u64, Error>>() == 112
);
