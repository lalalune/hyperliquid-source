//! Nested display-name wrapper for the selected node #115 dispatcher arm.
extern crate alloc;
use alloc::{collections::BTreeMap, string::String};
use node115_display_name_state::{Address, Status, set_name};

/// Selected fields written by the nested display-name wrapper. Success writes
/// only the outer tag. The wrapper limit retains the original logical input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NestedReply<'a> {
    Accepted,
    WrapperLimit(&'a str),
    TooLong,
    TooShort,
    Duplicate,
}

impl NestedReply<'_> {
    pub fn tag(self) -> u8 {
        match self {
            Self::Accepted => 0x0e,
            _ => 0x0f,
        }
    }

    /// Word at output +0x10, when defined by this result.
    pub fn error_word(self) -> Option<u16> {
        Some(match self {
            Self::Accepted => return None,
            Self::WrapperLimit(_) => 0x158,
            Self::TooLong => Status::TooLong as u16,
            Self::TooShort => Status::TooShort as u16,
            Self::Duplicate => Status::Duplicate as u16,
        })
    }
}

/// Nested arm after admission. Check the byte count before taking an owned
/// copy for the core. The returned borrow models the input descriptor logically.
pub fn set_nested_name<'a>(
    names: &mut BTreeMap<Address, String>,
    user: Address,
    name: &'a str,
) -> NestedReply<'a> {
    if name.len() >= 101 {
        return NestedReply::WrapperLimit(name);
    }
    match set_name(names, user, name.into()) {
        Status::Accepted => NestedReply::Accepted,
        Status::TooLong => NestedReply::TooLong,
        Status::TooShort => NestedReply::TooShort,
        Status::Duplicate => NestedReply::Duplicate,
    }
}
