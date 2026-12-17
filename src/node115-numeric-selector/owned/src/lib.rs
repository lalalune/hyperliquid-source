#![no_std]

extern crate alloc;

use alloc::boxed::Box;
use node115_numeric_selector::{Selector, project};

/// Normal returns of node #115 0x46aa760, independent of the input lifetime.
#[derive(Debug, PartialEq, Eq)]
pub enum OwnedSelector {
    Numeric(u64),
    Copied(Box<[u8]>),
}

impl OwnedSelector {
    pub fn parse(input: &[u8]) -> Self {
        match project(input) {
            Selector::Numeric(n) => Self::Numeric(n),
            Selector::CopySource(bytes) => Self::Copied(Box::from(bytes)),
        }
    }

    /// Apply only the observed stores to the first 32 bytes of caller storage.
    /// The address is observational and expires with the owner. This record
    /// transfers no ownership and cannot be used to reconstruct a Box.
    pub fn write_prefix(&self, out: &mut [u8; 32]) {
        match self {
            Self::Numeric(n) => {
                out[8..16].copy_from_slice(&n.to_le_bytes());
                out[..2].copy_from_slice(&0x1a2u16.to_le_bytes());
            }
            Self::Copied(bytes) => {
                let len = (bytes.len() as u64).to_le_bytes();
                let address = if bytes.is_empty() {
                    1
                } else {
                    bytes.as_ptr() as u64
                };
                out[..2].copy_from_slice(&0x68u16.to_le_bytes());
                out[8..16].copy_from_slice(&len);
                out[16..24].copy_from_slice(&address.to_le_bytes());
                out[24..].copy_from_slice(&len);
            }
        }
    }
}
