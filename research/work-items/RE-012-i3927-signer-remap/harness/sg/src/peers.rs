//! Signers of a set of owners (#115 0x37bf830 is the fold that fills the collected vector).
//! The four spellings compile to the same fold. All are kept because their number changes the order of the codegen units.
use base::*;
use std::collections::BTreeSet;

#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;

#[repr(C)]
pub struct Profile {
    prefix: [u64; 7],
    tag: u32,
    pub signer: Address,
    tail: u64,
}
#[repr(C)]
pub struct Context {
    prefix: [u64; 26],
    pub profiles: L1Map<Address, Profile>,
}
type S = BTreeSet<Address>;
impl Context {
    fn profile(&self, o: &Address) -> Option<&Profile> {
        self.profiles.get(o)
    }
    fn signer(&self, o: Address) -> Address {
        *self.profiles.get(&o).map_or(&o, |p| &p.signer)
    }
    pub fn signers(&self, owners: &S) -> S {
        owners.iter().map(|o| self.signer(*o)).collect()
    }
    fn signer_by_ref(&self, o: &Address) -> Address {
        let o = *o;
        *self.profiles.get(&o).map_or(&o, |p| &p.signer)
    }
    pub fn signers_by_ref(&self, owners: &S) -> S {
        owners.iter().map(|o| self.signer_by_ref(o)).collect()
    }
    fn signer_by_copy(&self, o: &Address) -> Address {
        *self.profiles.get(o).map_or(o, |p| &p.signer)
    }
    pub fn signers_by_copy(&self, owners: &S) -> S {
        owners.iter().map(|o| self.signer_by_copy(&{ *o })).collect()
    }
    fn signer_by_profile(&self, o: Address) -> Address {
        *self.profile(&o).map_or(&o, |p| &p.signer)
    }
    pub fn signers_by_profile(&self, owners: &S) -> S {
        owners.iter().map(|o| self.signer_by_profile(*o)).collect()
    }
}
#[inline(never)]
pub fn users() {
    use std::hint::black_box as b;
    b(Context::signers as *const ());
    b(Context::signers_by_ref as *const ());
    b(Context::signers_by_copy as *const ());
    b(Context::signers_by_profile as *const ());
}
