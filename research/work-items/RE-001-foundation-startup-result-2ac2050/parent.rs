enum Outcome {
    NetworkUpgrade(Box<Outer<F13>>),
    Fresh(Box<Outer<F13>>),
    Stale(Vec<Element>),
    #[cfg(not(short))]
    Missing,
    #[cfg(extra)]
    Other,
}
#[repr(C)]
struct Rows([u64; 2], Vec<u32>, BTreeMap<u32, ()>, [u64; 5]);
#[used]
static ROWS: unsafe fn(*mut Rows) = std::ptr::drop_in_place::<Rows>;
#[inline(never)]
#[no_mangle]
fn consume_map(x: BTreeMap<u32, ()>) {
    for (k, _) in x {
        black_box(k);
    }
}
#[inline(never)]
#[no_mangle]
fn consume_map2(x: BTreeMap<u32, ()>) {
    for (k, _) in x {
        black_box((k, k));
    }
}
extern "Rust" {
    fn get_outcome() -> Outcome;
    fn get_rows() -> Rows;
}
async fn more() {
    cycle().await
}
async fn parent(x: Arc<Provider>, y: Arc<Remote>, z: Arc<Config>, mode: bool) {
    let one;
    let two;
    let three;
    let choice = setup([0; 18]).await;
    #[cfg(borrow)]
    let borrowed = &choice;
    #[cfg(borrow)]
    black_box(borrowed);
    #[cfg(not(borrow))]
    match choice {
        Outcome::NetworkUpgrade(a) => {
            black_box(a);
        }
        Outcome::Fresh(b) => {
            black_box(b);
        }
        _ => (),
    }
    one = unsafe { failure() };
    two = unsafe { failure() };
    three = unsafe { failure() };
    black_box((one, two, three));
    let rows = unsafe { get_rows() };

    more().await;
    black_box((&rows, x, y, z, mode));
}
fn parent_drop<T>(_: fn(Arc<Provider>, Arc<Remote>, Arc<Config>, bool) -> T) -> unsafe fn(*mut T) {
    const {
        assert!(std::mem::size_of::<T>() == 4288);
        assert!(std::mem::size_of::<Outcome>() == 24);
        assert!(std::mem::size_of::<std::task::Poll<Outcome>>() == 24);
    }
    std::ptr::drop_in_place::<T>
}
#[no_mangle]
pub fn expose_parent() -> *const () {
    parent_drop(parent) as *const ()
}

#[cfg(word)]
type Element = u32;
#[cfg(not(word))]
type Element = [u8; 4];

#[no_mangle]
pub fn empty_data_pointer() -> *const Element {
    Vec::<Element>::new().as_ptr()
}
