//! Retained-row validator at 0x4fadcc0. Initialized synthetic snapshots only.
//! Neither the owner nor descriptor pointer fields are dereferenced.

use super::owners::release_then;

const ABSENT: u64 = (1 << 63) + 1;

fn word(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

/// The owner prefix includes the child's nested hash. The descriptor ends
/// with the final-row flag. Unused regions can contain arbitrary padding.
pub struct RetainedRow<'a> {
    pub owner: &'a [u8; 0x368],
    pub descriptor: &'a [u8; 50],
}

impl RetainedRow<'_> {
    fn has_proof(&self) -> bool {
        word(self.owner, 0x188) != 1 << 63
    }

    fn is_final(&self) -> bool {
        self.descriptor[49] & 1 != 0
    }

    /// True continues to attachment validation without writing the result.
    /// On rejection only the native result fields are overwritten.
    pub fn admit_header(&self, out: &mut [u8; 72], signed: impl FnOnce(&[u8]) -> [u8; 72]) -> bool {
        if !self.is_final() && self.has_proof() {
            out[0] = 26;
            return false;
        }
        let base = if word(self.owner, 0x28) == ABSENT {
            0x30
        } else if word(self.owner, 0xb8) == ABSENT {
            0x28
        } else {
            0xb8
        };
        let observed = word(self.owner, base + 0x30);
        let expected = word(self.descriptor, 0);
        if observed != expected {
            out[0] = 22;
            out[8..16].copy_from_slice(&observed.to_le_bytes());
            out[16..24].copy_from_slice(&expected.to_le_bytes());
            return false;
        }
        if self.descriptor[16] & 1 != 0 {
            let hash = &self.owner[base + 0x48..base + 0x68];
            let previous = &self.descriptor[17..49];
            if hash != previous {
                out[0] = 23;
                out[1..33].copy_from_slice(hash);
                out[33..65].copy_from_slice(previous);
                return false;
            }
        }
        let record = signed(&self.owner[0x10..0x188]);
        if record[0] != 46 {
            *out = record;
            return false;
        }
        true
    }
}

/// Declared digest and the bytes behind one 40-byte attachment entry.
pub struct Attachment<'a> {
    pub digest: [u8; 32],
    pub bytes: &'a [u8],
}

/// The supplied header slice does not represent the owner's storage.
#[derive(Debug, PartialEq, Eq)]
pub struct HeaderLengthMismatch;

impl RetainedRow<'_> {
    /// Replay the normal exits of 0x4fadcc0. Supply resolved slices instead
    /// of native pointers. The signed and digest callbacks receive the
    /// original block first and, if reached, the child starting at +0x188.
    /// A malformed snapshot is a harness error, never a native rejection.
    #[allow(clippy::too_many_arguments)]
    pub fn replay(
        &self,
        out: &mut [u8; 72],
        header: &[[u8; 32]],
        attachments: &[Attachment<'_>],
        mut signed: impl FnMut(&[u8]) -> [u8; 72],
        nested: impl FnOnce(&[u8]) -> [u8; 72],
        mut digest: impl FnMut(&[u8]) -> [u8; 32],
        state: u32,
        slow_path: impl FnOnce(),
    ) -> Result<(), HeaderLengthMismatch> {
        if !self.admit_header(out, &mut signed) {
            return Ok(());
        }
        for entry in attachments {
            if super::keccak256(entry.bytes) != entry.digest {
                out[0] = 24;
                out[1..33].copy_from_slice(&entry.digest);
                return Ok(());
            }
        }
        let count = word(self.owner, 0x20);
        if count != attachments.len() as u64 {
            out[0] = 25;
        } else if count != header.len() as u64 {
            return Err(HeaderLengthMismatch);
        } else if !attachments
            .iter()
            .map(|entry| entry.digest)
            .eq(header.iter().copied())
        {
            out[0] = 25;
        } else if !self.is_final() {
            out[0] = 46;
        } else if !self.has_proof() {
            out[0] = 27;
        } else {
            let parent = digest(&self.owner[0x10..0x188]);
            let offset = if word(self.owner, 0x28) == ABSENT {
                0x60
            } else {
                0xb0
            };
            let round = word(self.owner, offset).saturating_add(1);
            super::replay_caller(
                out,
                self.owner[0x188..].try_into().unwrap(),
                parent,
                round,
                signed,
                nested,
                digest,
                state,
                slow_path,
            );
        }
        Ok(())
    }
}

/// Storage passed to the deallocator or the next tree destructor to visit.
/// Tree offsets are relative to the retained allocation, at the root word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Release {
    AttachmentContents,
    Storage { address: u64, size: usize },
    CertificateTree { offset: usize },
    TimeoutTree { offset: usize },
}

impl RetainedRow<'_> {
    /// Use as the event sink for AttachmentList::validate or adapt. Supply
    /// fully initialized snapshots of valid owners. Tree drains are separate
    /// operations. If one tree handoff unwinds, visit the remaining fields
    /// during cleanup. Storage callbacks and cleanup must return normally.
    pub fn expand_release(&self, event: super::OwnerEvent, mut emit: impl FnMut(Release)) {
        use super::OwnerEvent;
        match event {
            OwnerEvent::Storage { address, size } => emit(Release::Storage { address, size }),
            OwnerEvent::AttachmentContents => emit(Release::AttachmentContents),
            OwnerEvent::BlockContents => {
                release_then(
                    &mut emit,
                    |sink| self.release_block(0x10, sink),
                    |sink| {
                        if self.has_proof() {
                            release_then(
                                sink,
                                |sink| self.release_block(0x188, sink),
                                |sink| self.release_rows(0x300, false, sink),
                            );
                        }
                    },
                );
            }
        }
    }

    fn release_block(&self, base: usize, emit: &mut impl FnMut(Release)) {
        self.release_buffer(base, 32, emit);
        let parent = base + 24;
        if word(self.owner, parent) == ABSENT {
            self.release_rows(parent + 8, false, emit);
        } else {
            release_then(
                emit,
                |sink| {
                    release_then(
                        sink,
                        |sink| self.release_rows(parent, false, sink),
                        |sink| self.release_rows(parent + 0x68, true, sink),
                    );
                },
                |sink| {
                    if word(self.owner, parent + 0x90) != ABSENT {
                        self.release_rows(parent + 0x90, false, sink);
                    }
                },
            );
        }
    }

    fn release_rows(&self, at: usize, timeout: bool, emit: &mut impl FnMut(Release)) {
        if word(self.owner, at) == 1 << 63 {
            let offset = at + 8;
            emit(if timeout {
                Release::TimeoutTree { offset }
            } else {
                Release::CertificateTree { offset }
            });
        } else {
            self.release_buffer(at, if timeout { 104 } else { 96 }, emit);
        }
    }

    fn release_buffer(&self, at: usize, stride: usize, emit: &mut impl FnMut(Release)) {
        let capacity = word(self.owner, at) as usize;
        if capacity != 0 {
            emit(Release::Storage {
                address: word(self.owner, at + 8),
                size: capacity.wrapping_mul(stride),
            });
        }
    }
}

impl RetainedRow<'_> {
    /// Replay with the descriptor's state word at both signed calls and
    /// the nested verifier. Supply initialized parent and child stack images.
    /// The nested verifier overwrites the child's signed result in place.
    /// The mismatch initializer state is separate from the descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn replay_admission(
        &self,
        out: &mut [u8; 72],
        header: &[[u8; 32]],
        attachments: &[Attachment<'_>],
        scratch: [[u8; 72]; 2],
        gates: &impl super::SignedGates,
        nested: impl FnOnce(&mut [u8; 72], &[u8; 0x68], u64),
        initializer_state: u32,
        slow_path: impl FnOnce(),
    ) -> Result<(), HeaderLengthMismatch> {
        let state = word(self.descriptor, 8);
        let [mut parent, child] = scratch;
        let shared = std::cell::Cell::new(child);
        self.replay(
            out,
            header,
            attachments,
            |block| {
                let prefix = block[..0x178].try_into().unwrap();
                if block.len() == 0x178 {
                    super::replay_signed(&mut parent, prefix, state, gates);
                    parent
                } else {
                    let mut record = shared.get();
                    super::replay_signed(&mut record, prefix, state, gates);
                    shared.set(record);
                    record
                }
            },
            |qc| {
                let mut record = shared.get();
                nested(&mut record, qc.try_into().unwrap(), state);
                record
            },
            |block| gates.digest_zero(block[..0x178].try_into().unwrap()),
            initializer_state,
            slow_path,
        )
    }
}
