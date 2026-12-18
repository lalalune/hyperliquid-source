#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(u64)]
pub enum Flag {
    A,
    B,
}
#[repr(C)]
pub struct Row(Flag, [u8; 64], [u64; 2], [u8; 20]);
#[derive(Debug)]
#[repr(u16, align(16))]
pub enum Error {
    A(String, Vec<u64>, Box<Error>) = 0,
    B(Vec<Vec<u8>>) = 1,
    C([Vec<u64>; 4], u64) = 0x1a1,
    Missing = 0x156,
}
#[repr(C)]
pub struct Dex([u64; 49], [u64; 15]);
pub struct Event(Vec<u64>, String);
unsafe extern "Rust" {
    safe fn release(e: &mut Event);
}
impl Drop for Event {
    fn drop(&mut self) {
        release(self)
    }
}
unsafe extern "Rust" {
    safe fn gather(
        x: &mut [u64; 15],
        clock: [u32; 3],
        f: bool,
        dex: &mut [u64; 49],
        ctx: &mut u64,
        e: &mut Vec<Event>,
    ) -> Vec<Row>;
    safe fn publish(e: Vec<Event>, i: usize, ctx: &mut u64);
}
#[inline(never)]
pub fn gather_rows(
    x: &mut [u64; 15],
    clock: [u32; 3],
    f: bool,
    dex: &mut [u64; 49],
    ctx: &mut u64,
    e: &mut Vec<Event>,
) -> Vec<Row> {
    gather(x, clock, f, dex, ctx, e)
}
#[inline(never)]
pub fn publish_all(e: Vec<Event>, i: usize, ctx: &mut u64) {
    publish(e, i, ctx)
}

pub fn index(state: &mut Vec<Dex>, i: usize) -> &mut Dex {
    state.get_mut(i).ok_or(Error::Missing).unwrap()
}
#[unsafe(no_mangle)]

pub fn produce(
    ix: Vec<usize>,
    state: &mut Vec<Dex>,
    ctx: &mut u64,
    clock: &[u32; 3],
    flag: &bool,
) -> Vec<Row> {
    ix.into_iter()
        .flat_map(|i| {
            // Capture the publisher before the registry in the four-word closure.
            let _ = &mut *ctx;
            let dex = index(state, i);
            let x = &mut dex.1;
            let ctx = &mut *ctx;
            let mut events = Vec::new();
            let result = gather_rows(x, *clock, *flag, &mut dex.0, ctx, &mut events);
            publish_all(events, i, ctx);
            result
        })
        .collect()
}

const _: () = {
    assert!(size_of::<Row>() == 112 && size_of::<Dex>() == 512);
    assert!(size_of::<Error>() == 112 && align_of::<Error>() == 16);
};
