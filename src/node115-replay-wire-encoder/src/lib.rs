//! Prefix encoding for the selected replay Block-or-Tx writer.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
use alloc::vec::Vec;

use node115_varint_buffer_writer::{Error as VarintError, write_u64};

use node115_client_block_success::{
    AdmittedTimestamp, Attachment, Block, Client, CommitProof, Header, Parent, QuorumCertificate,
    ReplayPayload, Signature, TimeoutCertificate, admit_timestamp,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplayEncodeError {
    Varint(VarintError),
    BufferGrowth,
    InvalidTimestamp,
    InvalidClientBlocksError,
}

/// Encode a successful #115 gossip response (0x5aaa810 -> 0x4fb65f0).
/// Every block is followed directly by its attachment vector. The replay
/// variant and the replay attachment option are both absent on this path.
pub fn encode_client_blocks(clients: &[&Client]) -> Result<Vec<u8>, ReplayEncodeError> {
    let mut output = Output(Vec::new());
    output.scalar(0)?;
    output.scalar(0)?;
    output.length(clients.len())?;
    for client in clients {
        output.block(&client.block)?;
        output.attachments(&client.attachments)?;
    }
    Ok(output.0)
}

/// Encode the Err branch of the same client-block response as
/// [`encode_client_blocks`]. Pass the decoded error's index and fields.
/// Reject inconsistent logical inputs before writing any prefix bytes.
pub fn encode_client_blocks_error(
    index: u32,
    fields: Option<[u64; 2]>,
) -> Result<Vec<u8>, ReplayEncodeError> {
    match (index, fields) {
        (0 | 2 | 3 | 4, None) | (1 | 5 | 6, Some(_)) => {}
        _ => return Err(ReplayEncodeError::InvalidClientBlocksError),
    }

    let mut output = Output(Vec::new());
    output.scalar(0)?;
    output.scalar(1)?;
    output.scalar(u64::from(index))?;
    if let Some([first, second]) = fields {
        output.scalar(first)?;
        output.scalar(second)?;
    }
    Ok(output.0)
}

struct Output(Vec<u8>);

impl Output {
    fn scalar(&mut self, value: u64) -> Result<(), ReplayEncodeError> {
        write_u64(&mut self.0, value).map_err(ReplayEncodeError::Varint)
    }

    fn raw(&mut self, bytes: &[u8]) -> Result<(), ReplayEncodeError> {
        self.0
            .try_reserve(bytes.len())
            .map_err(|_| ReplayEncodeError::BufferGrowth)?;
        self.0.extend_from_slice(bytes);
        Ok(())
    }

    fn length(&mut self, length: usize) -> Result<(), ReplayEncodeError> {
        self.scalar(length as u64)
    }

    fn blob(&mut self, bytes: &[u8]) -> Result<(), ReplayEncodeError> {
        self.length(bytes.len())?;
        self.raw(bytes)
    }

    fn option<T: ?Sized>(
        &mut self,
        value: Option<&T>,
        write: impl FnOnce(&mut Self, &T) -> Result<(), ReplayEncodeError>,
    ) -> Result<(), ReplayEncodeError> {
        self.raw(&[u8::from(value.is_some())])?;
        if let Some(value) = value {
            write(self, value)?;
        }
        Ok(())
    }

    fn signature(&mut self, value: &Signature) -> Result<(), ReplayEncodeError> {
        for limb in value.limbs {
            self.scalar(limb)?;
        }
        self.raw(&[value.recovery])
    }

    fn quorum(&mut self, value: &QuorumCertificate) -> Result<(), ReplayEncodeError> {
        for field in value.fields {
            self.scalar(field)?;
        }
        self.raw(&value.hash)?;
        self.length(value.votes.len())?;
        for vote in &value.votes {
            self.raw(&vote.signer)?;
            self.signature(&vote.signature)?;
        }
        Ok(())
    }

    fn timeout(&mut self, value: &TimeoutCertificate) -> Result<(), ReplayEncodeError> {
        self.scalar(value.field)?;
        self.quorum(&value.quorum_certificate)?;
        self.length(value.votes.len())?;
        for vote in &value.votes {
            self.raw(&vote.signer)?;
            self.scalar(vote.field)?;
            self.signature(&vote.signature)?;
        }
        Ok(())
    }

    fn header(&mut self, value: &Header) -> Result<(), ReplayEncodeError> {
        let timestamp = value.timestamp;
        let seconds = unix_seconds(timestamp)?;
        self.raw(&value.address)?;
        self.length(value.hashes.len())?;
        for hash in &value.hashes {
            self.raw(hash)?;
        }
        self.scalar(((seconds << 1) ^ (seconds >> 63)) as u64)?;
        self.scalar(u64::from(timestamp.nanoseconds))?;
        match &value.parent {
            Parent::QuorumCertificate(certificate) => {
                self.scalar(0)?;
                self.quorum(certificate)
            }
            Parent::Timeout {
                certificate,
                quorum_certificate,
            } => {
                self.scalar(1)?;
                self.timeout(certificate)?;
                self.option(quorum_certificate.as_ref(), Self::quorum)
            }
        }
    }

    fn proof(&mut self, value: &CommitProof) -> Result<(), ReplayEncodeError> {
        self.signature(&value.signature)?;
        self.header(&value.header)?;
        self.quorum(&value.quorum_certificate)
    }

    fn block(&mut self, value: &Block) -> Result<(), ReplayEncodeError> {
        self.signature(&value.signature)?;
        self.header(&value.header)?;
        self.option(value.commit_proof.as_ref(), Self::proof)
    }

    fn attachments(&mut self, rows: &[Attachment]) -> Result<(), ReplayEncodeError> {
        self.length(rows.len())?;
        for row in rows {
            self.raw(&row.hash)?;
            self.blob(&row.bytes)?;
        }
        Ok(())
    }
}

/// Inverse of the owning decoder's date constructor on successfully decoded
/// fields. Check the full packed word and the clock domain through that same
/// admission helper before emitting independent fixture bytes.
fn unix_seconds(value: AdmittedTimestamp) -> Result<i64, ReplayEncodeError> {
    let year = i64::from((value.packed_date as i32) >> 13);
    let ordinal = i64::from((value.packed_date >> 4) & 0x1ff);
    let previous_year = year - 1;
    let days = 365 * previous_year + previous_year.div_euclid(4) - previous_year.div_euclid(100)
        + previous_year.div_euclid(400)
        + ordinal
        - 719_163;
    let seconds = days * 86_400 + i64::from(value.second_of_day);
    if admit_timestamp(seconds, value.nanoseconds) != Ok(value) {
        return Err(ReplayEncodeError::InvalidTimestamp);
    }
    Ok(seconds)
}

/// Encode the same logical replay prefix returned by the selected decoder.
/// The output omits transport framing, compression and native owner layout.
pub fn encode_replay_payload(payload: &ReplayPayload) -> Result<Vec<u8>, ReplayEncodeError> {
    match payload {
        ReplayPayload::Block { block, attachments } => {
            encode_replay_block(block, attachments.as_deref())
        }
        ReplayPayload::Tx(bytes) => {
            let mut output = Output(Vec::new());
            output.scalar(1)?;
            output.blob(bytes)?;
            Ok(output.0)
        }
    }
}

/// The two #115 connection owners at 0x5a63138 and 0x4fba243 share the
/// block. The second always writes an absent attachment option.
pub fn encode_replay_block(
    block: &Block,
    attachments: Option<&[Attachment]>,
) -> Result<Vec<u8>, ReplayEncodeError> {
    let mut output = Output(Vec::new());
    output.scalar(0)?;
    output.block(block)?;
    output.option(attachments, Output::attachments)?;
    Ok(output.0)
}
