//! Two #115 block row encodings. The shared signed header ends at the
//! parent. Neither path emits the commit-proof byte used by `BlockWire`.
//! The layouts below describe wire data, without a native ABI guarantee.
use crate::{
    ByteVec, Encode, EncodeError, EncoderImpl, Writer,
    de::{BlockHeaderWire, BlockSignature},
    forward::Envelope12,
};
use node115_attachment_reader::Attachment;
use std::sync::Arc;

/// One 0x190-stride row of the optional vector at 0x5823bc0.
/// Encode `Option<Vec<BlobRow>>` with `standard()` to include the presence
/// octet and, only for Some, the count. Each blob has a length but no ID.
#[derive(Debug, PartialEq, Eq)]
pub struct BlobRow {
    pub signature: BlockSignature,
    pub header: BlockHeaderWire,
    pub blobs: Vec<Arc<ByteVec>>,
}

impl Encode for BlobRow {
    fn encode<W: Writer>(&self, e: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        // 0x5b57470 sizes the pair together. 0x5b571f0 writes it in two calls.
        self.signature.encode(e)?;
        self.header.encode(e)?;
        self.blobs.encode(e)
    }
}

/// One 0x1b0-stride row at 0x4fb6130 and 0x4fb5fb0. The final native
/// field (+0x190) is written first, before the signature and header.
#[derive(Debug, PartialEq, Eq)]
pub struct AttachmentRow {
    pub fixed: [u8; 32],
    pub signature: BlockSignature,
    pub header: BlockHeaderWire,
    pub attachments: Vec<Attachment>,
}

impl Encode for AttachmentRow {
    fn encode<W: Writer>(&self, e: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        e.write_bytes(&self.fixed)?;
        self.signature.encode(e)?;
        self.header.encode(e)?;
        self.attachments.encode(e)
    }
}

/// Tag 2 of the two-pass envelope at 0x58230c0 in standard configuration.
#[derive(Debug, PartialEq, Eq)]
pub struct EnvelopeRows<'a> {
    pub number: usize,
    pub fixed: &'a [u8; 32],
    pub rows: &'a [AttachmentRow],
}

impl Encode for EnvelopeRows<'_> {
    fn encode<W: Writer>(&self, e: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        let envelope: Envelope12<'_, (), (), AttachmentRow> = Envelope12::V2 {
            number: self.number,
            fixed: self.fixed,
            rows: self.rows,
        };
        envelope.encode(e)
    }
}
