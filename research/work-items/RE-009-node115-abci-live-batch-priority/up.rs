#[allow(dead_code)]
#[repr(u16, align(16))]
pub enum Status {
    Message {
        a: [u8; 20],
        b: [u8; 20],
        c: [u8; 32],
        detail: Vec<u8>,
    } = 0,
    Rejected = 0xc6,
    Shared {
        detail: std::sync::Arc<dyn std::any::Any + Send + Sync>,
    } = 0x1a0,
    Nested {
        detail: Vec<Status>,
    } = 0x1a1,
}
pub type User = [u8; 20];
#[repr(C)]
pub struct Action {
    head: [u64; 2],
    pub kind: Kind,
    x: [u8; 5],
    flag: bool,
    y: [u8; 2],
}
#[repr(C)]
pub struct Kind {
    pub tag: u32,
    rest: [u32; 0x53],
}
const _: () = assert!(size_of::<Action>() == 0x168 && std::mem::offset_of!(Action, flag) == 0x165);
/// Accounts a checked action resolves to. The byte is 0 where #115 builds it.
#[repr(C)]
pub struct Signed {
    kind: u8,
    signer: User,
    account: User,
    owner: User,
}
pub type Check = Result<Signed, Status>;
#[repr(C)]
pub struct Indexed {
    index: usize,
    check: Check,
}
#[repr(C)]
pub struct Checked<'a> {
    pub action: &'a Action,
    status: Indexed,
}
const _: () =
    assert!(size_of::<Checked>() == 144 && size_of::<Check>() == 112 && size_of::<Prior>() == 112);
type Prior = Result<(), Status>;

pub fn push<'a>(v: &mut Vec<Checked<'a>>, r: Checked<'a>) {
    v.push(r)
}
