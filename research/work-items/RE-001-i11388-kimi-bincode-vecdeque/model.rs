#![forbid(unsafe_code)]
//! Independently authored compatible-layout witness, not recovered private types.

use bincode_fork::{
    varint_encode_u64, Configuration, Encode, EncodeError, Encoder, EncoderImpl, Endian,
    SizeWriter, Writer,
};
use std::collections::VecDeque;

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Element {
    pub address: [u8; 20],
    pub first: [u64; 4],
    pub second: [u64; 4],
    pub flag: bool,
}

const _: () = {
    assert!(std::mem::size_of::<Element>() == 96);
    assert!(std::mem::align_of::<Element>() == 8);
    assert!(std::mem::offset_of!(Element, first) == 24);
    assert!(std::mem::offset_of!(Element, second) == 56);
    assert!(std::mem::offset_of!(Element, flag) == 88);
};

impl Encode for Element {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        encoder.writer().write(&self.address)?;
        self.first.encode(encoder)?;
        self.second.encode(encoder)?;
        encoder.writer().write(&[u8::from(self.flag)])
    }
}

#[repr(transparent)]
pub struct Queue(pub VecDeque<Element>);

impl Encode for Queue {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        varint_encode_u64(encoder.writer(), Endian::Little, self.0.len() as u64)?;
        for item in &self.0 {
            item.encode(encoder)?;
        }
        Ok(())
    }
}

pub fn encode_vecdeque_element(
    value: &Queue,
    encoder: &mut EncoderImpl<SizeWriter, Configuration>,
) -> Result<(), EncodeError> {
    value.encode(encoder)
}
