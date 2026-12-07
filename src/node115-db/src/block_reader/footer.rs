//! Locate the index and metaindex of a block-based SST from its file trailer.
use node115_block_handle_codec::{BlockHandle, InputSlice, decode_into};

#[derive(Debug, PartialEq, Eq)]
pub struct TableFooter {
    pub format_version: u32,
    pub checksum_type: u8,
    pub metaindex: BlockHandle,
    pub index: BlockHandle,
}

#[derive(Debug, PartialEq, Eq)]
pub enum FooterError {
    TooShort,
    WrongTableType,
    UnsupportedVersion(u32),
    UnsupportedChecksum(u8),
    InvalidHandle,
}

impl TableFooter {
    /// Read the tail of a complete file, or a suffix containing its entire footer.
    ///
    /// For current-format magic, the native decoder checks the version before the
    /// 53-byte requirement. A 48–52-byte suffix with an unsupported version
    /// therefore returns UnsupportedVersion. Callers doing partial reads should
    /// supply a full 53-byte suffix when available.
    pub fn read_block_based(file: &[u8]) -> Result<Self, FooterError> {
        const LEGACY: u64 = 0xdb4775248b80fb57;
        const CURRENT: u64 = 0x88e241b785f4cff7;
        if file.len() < 48 {
            return Err(FooterError::TooShort);
        }
        let magic = u64::from_le_bytes(file.last_chunk().unwrap().to_owned());
        let (format_version, checksum_type, handles) = match magic {
            LEGACY => (0, 1, &file[file.len() - 48..]),
            CURRENT => {
                let version =
                    u32::from_le_bytes(file[file.len() - 12..file.len() - 8].try_into().unwrap());
                if version > 5 {
                    return Err(FooterError::UnsupportedVersion(version));
                }
                let tail = file.last_chunk::<53>().ok_or(FooterError::TooShort)?;
                if tail[0] > 4 {
                    return Err(FooterError::UnsupportedChecksum(tail[0]));
                }
                (version, tail[0], &tail[1..])
            }
            _ => return Err(FooterError::WrongTableType),
        };
        let mut input = InputSlice::new(handles);
        let mut metaindex = BlockHandle::default();
        let mut index = BlockHandle::default();
        if !decode_into(&mut metaindex, &mut input).is_ok()
            || !decode_into(&mut index, &mut input).is_ok()
        {
            return Err(FooterError::InvalidHandle);
        }
        Ok(Self {
            format_version,
            checksum_type,
            metaindex,
            index,
        })
    }
}
