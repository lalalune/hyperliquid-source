pub type User = [u8; 20];
#[allow(dead_code)]
pub enum Detail<E> {
    A([u8; 40]),
    B,
    C,
    D,
    E(E),
}
#[allow(dead_code)]
pub enum Reply<E> {
    A(Vec<Detail<E>>),
    B(Vec<Option<E>>),
    C([u8; 32]),
    D(Vec<u64>),
    E(Option<E>),
    F(Option<E>),
    G,
    H,
    I,
    J,
    K,
    L,
    M(Vec<String>),
    N,
    O,
}
#[repr(C)]
pub struct Outcome {
    pub reply: Result<Reply<String>, String>,
    pub user: User,
}
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[unsafe(no_mangle)]
pub fn destroy(item: Outcome) {
    drop(item)
}
#[unsafe(no_mangle)]
pub fn cleanup() -> unsafe fn(*mut Outcome) {
    std::ptr::drop_in_place::<Outcome>
}

// The prefix is owned. Its variant-specific destructor remains external.
#[repr(C, align(16))]
pub struct Input([u8; 240]);

unsafe extern "Rust" {
    fn release(input: &mut Input);
}

impl Drop for Input {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { release(self) }
    }
}

#[repr(C)]
pub struct Executed {
    pub input: Input,
    pub outcome: Outcome,
}

const _: () = {
    assert!(size_of::<Executed>() == 304);
    assert!(std::mem::offset_of!(Executed, outcome) == 240);
    assert!(std::mem::offset_of!(Outcome, user) == 40);
};

#[unsafe(no_mangle)]
pub fn row_cleanup() -> unsafe fn(*mut Executed) {
    std::ptr::drop_in_place::<Executed>
}
