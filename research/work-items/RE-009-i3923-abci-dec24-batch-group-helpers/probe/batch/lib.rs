//! Stand-in types with the sizes, alignment and drop glue seen in #115. Names are ours.

#[repr(u16, align(16))]
pub enum Status {
    Message { a: [u8; 20], b: [u8; 20], c: [u8; 32], detail: Vec<u8> } = 0,
    Rejected = 0xc6,
    Nested { detail: Vec<Status> } = 0x1a1,
}

pub type Prior = Result<(), Status>;

#[repr(C)]
pub struct Action(pub [u64; 45]);

#[repr(C)]
pub struct Batch {
    pub actions: Vec<Action>,
    pub nonce: u64,
}

#[repr(C)]
pub struct Checked<'a> {
    pub action: &'a Action,
    pub index: usize,
    pub check: Prior,
}

pub type Group<'a> = (&'a Batch, Vec<Prior>);
pub type Prepared<'a> = (&'a Batch, Vec<Checked<'a>>);
