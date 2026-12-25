// MIT. Wire projection for the 0x1b0 stride of #115 0x4fb5fb0.
use bincode_fork::{
    Encode, EncodeError, EncoderImpl, Writer,
    de::{BlockHeaderWire, BlockSignature},
    forward::Envelope12,
    wire_compat::attachment_reader::Attachment,
};

pub struct Row {
    pub fixed: [u8; 32],
    pub signature: BlockSignature,
    pub header: BlockHeaderWire,
    pub attachments: Vec<Attachment>,
}

impl Encode for Row {
    fn encode<W: Writer>(&self, e: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        // One fixed write matters when the buffer has only 31 bytes left.
        e.write_bytes(&self.fixed)?;
        self.signature.encode(e)?;
        self.header.encode(e)?;
        // No commit-proof presence octet between the header and count.
        self.attachments.encode(e)
    }
}

pub struct Message<'a> {
    pub number: usize,
    pub fixed: &'a [u8; 32],
    pub rows: &'a [Row],
}

impl Encode for Message<'_> {
    fn encode<W: Writer>(&self, e: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        let frame: Envelope12<'_, (), (), Row> = Envelope12::V2 {
            number: self.number,
            fixed: self.fixed,
            rows: self.rows,
        };
        frame.encode(e)
    }
}
