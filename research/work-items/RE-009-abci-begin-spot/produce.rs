#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
pub struct Row([u64; 9], [u64; 2], [u8; 20]);
#[repr(u16, align(16))]
pub enum Status {
    A(String, Vec<u64>, Box<Status>) = 0,
    B(Vec<Vec<u8>>) = 1,
    C([Vec<u64>; 4], u64) = 0x1a1,
}

pub enum Reply {
    Data([u64; 7]),
    Error(Status),
}
pub struct Out {
    user: [u8; 20],
    reply: Reply,
    key: [u64; 2],
}
pub enum Extra {
    Full(Vec<u64>, [u64; 9]),
    Nothing,
    Index(u64),
}
unsafe extern "Rust" {
    safe fn route(a: [u64; 9], b: [u8; 20], e: Extra, c: &mut u64) -> Reply;
}
#[inline(never)]
pub fn short_route(a: [u64; 9], b: [u8; 20], e: Extra, c: &mut u64) -> Reply {
    route(a, b, e, c)
}
#[unsafe(no_mangle)]
pub fn produce(rows: Vec<Row>, c: &mut u64) -> Vec<Out> {
    rows.into_iter()
        .map(|Row(order, key, user)| Out {
            user,
            reply: short_route(order, user, Extra::Index(key[1]), c),
            key,
        })
        .collect()
}

const _: () = {
    assert!(size_of::<Row>() == 112 && size_of::<Out>() == 160);
    assert!(size_of::<Reply>() == 112 && size_of::<Extra>() == 96);
    assert!(std::mem::offset_of!(Out, reply) == 0 && std::mem::offset_of!(Out, key) == 112);
    assert!(std::mem::offset_of!(Out, user) == 128);
};
