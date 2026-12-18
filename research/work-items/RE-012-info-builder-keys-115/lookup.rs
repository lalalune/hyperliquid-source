// SPDX-License-Identifier: MIT
//! Isolate the owner lookup for object comparison without cross-crate ThinLTO.
#[repr(C, align(16))]
pub struct Record([u8; 224]);

#[derive(PartialEq, Eq)]
pub struct Owner([u8; 20]);

impl std::hash::Hash for Owner {
    fn hash<H: std::hash::Hasher>(&self, h: &mut H) {
        h.write(&self.0);
    }
}

#[no_mangle]
pub fn lookup<'a>(
    index: &'a indexmap::IndexMap<Owner, Record>,
    owner: &Owner,
) -> Option<&'a Record> {
    index.get(owner)
}
