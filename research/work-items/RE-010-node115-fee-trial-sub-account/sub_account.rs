//! Sub-account-modify wrapper: clone the request and pass it on.
#![allow(dead_code, improper_ctypes)]
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type User = [u8; 20];
/// 112 bytes.
#[repr(u16)]
pub enum Error { Other([u128; 6]), Last = 0x1a1 }
#[repr(u8)]
pub enum Resp { Wide([u128; 7]) = 0, Done = 0xe }

#[repr(C)]
pub struct State { p0: [u8; 0x3c58], subs: u64 }

/// The user is declared first. The compiler places the name at 0 and the user at 0x18.
pub struct Modify { user: User, name: Option<String> }
const _: () = assert!(std::mem::offset_of!(Modify, name) == 0 && std::mem::offset_of!(Modify, user) == 0x18);

/// In its own codegen unit. The slice keeps the length bound, so no overflow check remains.
mod text {
    pub fn copy(s: &String) -> String {
        s[..s.len()].to_owned()
    }
}

impl Clone for Modify {
    #[inline]
    fn clone(&self) -> Self {
        let user = self.user;
        let name = match &self.name {
            None => None,
            Some(s) => Some(text::copy(s)),
        };
        Modify { user, name }
    }
}

// Outside this comparison.
unsafe extern "Rust" {
    fn modify_inner(subs: &mut u64, user: &User, v: Modify) -> Result<(), Error>;
}

#[inline(never)]
fn sub_account_modify(v: &Modify, user: &User, s: &mut State) -> Result<Resp, Error> {
    unsafe { modify_inner(&mut s.subs, user, v.clone()) }?;
    Ok(Resp::Done)
}

fn main() {
    black_box(sub_account_modify as *const ());
}
