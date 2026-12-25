//! Stand-in types with the sizes, alignment and drop behaviour seen in #115. Names are ours.

unsafe extern "Rust" {
    fn release_remote(remote: &mut Remote);
}

/// In #115 tag 0x160 is dropped by a separate function that receives a pointer into the status.
pub struct Remote(pub [u64; 4]);

impl Drop for Remote {
    fn drop(&mut self) {
        unsafe { release_remote(self) }
    }
}

#[repr(u16, align(16))]
pub enum Status {
    Message { a: [u8; 20], b: [u8; 20], c: [u8; 32], detail: Vec<u8> } = 0,
    Rejected = 0xc6,
    Remote { at: u64, source: Remote } = 0x160,
    Nested { detail: Vec<Status> } = 0x1a1,
}

pub type User = [u8; 20];

#[repr(C)]
pub struct Signed {
    pub kind: u8,
    pub signer: User,
    pub account: User,
    pub owner: User,
}

pub type Prior = Result<User, Status>;
pub type Check = Result<Signed, Status>;

#[repr(C)]
pub struct Action(pub [u64; 45]);

#[repr(C)]
pub struct Batch {
    pub actions: Vec<Action>,
    pub nonce: u64,
}

#[repr(C)]
pub struct Outcome {
    pub index: usize,
    pub check: Check,
}

#[repr(C)]
pub struct Checked<'a> {
    pub action: &'a Action,
    pub outcome: Outcome,
}

const _: () = assert!(size_of::<Prior>() == 0x70 && size_of::<Check>() == 0x70 && size_of::<Checked>() == 0x90);

pub type Group<'a> = (&'a Batch, Vec<Prior>);
pub type Prepared<'a> = (&'a Batch, Vec<Checked<'a>>);
