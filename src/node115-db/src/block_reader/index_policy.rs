//! Select the encoded index layout from the table's decoded properties entries.
use node115_block_handle_codec::{BlockHandle, decode_varint64};
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum IndexKind {
    #[default]
    Binary,
    Hash,
    Partitioned,
    BinaryWithFirstKey,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IndexPolicy {
    pub includes_sequence: bool,
    pub full_values: bool,
    pub kind: IndexKind,
}
#[derive(Debug, Eq, PartialEq)]
pub enum PolicyError {
    DuplicateField,
    MalformedInteger,
    UnknownIndex(u32),
    ShortInternalKey,
}
impl IndexPolicy {
    pub fn from_properties<'a>(
        entries: impl IntoIterator<Item = (&'a [u8], &'a [u8])>,
    ) -> Result<Self, PolicyError> {
        let mut user = None;
        let mut delta = None;
        let mut kind = None;
        for (key, raw) in entries {
            let field = match key {
                b"rocksdb.index.key.is.user.key" => &mut user,
                b"rocksdb.index.value.is.delta.encoded" => &mut delta,
                b"rocksdb.block.based.table.index.type" => {
                    let id = u32::from_le_bytes(
                        raw.try_into().map_err(|_| PolicyError::MalformedInteger)?,
                    );
                    let k = match id {
                        0 => IndexKind::Binary,
                        1 => IndexKind::Hash,
                        2 => IndexKind::Partitioned,
                        3 => IndexKind::BinaryWithFirstKey,
                        v => return Err(PolicyError::UnknownIndex(v)),
                    };
                    if kind.replace(k).is_some() {
                        return Err(PolicyError::DuplicateField);
                    }
                    continue;
                }
                _ => continue,
            };
            let (value, end) = decode_varint64(raw, 0).ok_or(PolicyError::MalformedInteger)?;
            if end != raw.len() {
                return Err(PolicyError::MalformedInteger);
            }
            if field.replace(value).is_some() {
                return Err(PolicyError::DuplicateField);
            }
        }
        Ok(Self {
            includes_sequence: user.unwrap_or(0) == 0,
            full_values: delta.unwrap_or(0) == 0,
            kind: kind.unwrap_or_default(),
        })
    }
    pub fn has_first_key(self) -> bool {
        self.kind == IndexKind::BinaryWithFirstKey
    }
    /// On a restart the first encoded handle is absolute even in a delta index.
    pub fn delta_base(self, at_restart: bool, previous: BlockHandle) -> Option<BlockHandle> {
        (!self.full_values && !at_restart).then_some(previous)
    }
    /// Returns the bytewise user portion of an index separator (no user timestamps assumed).
    pub fn user_separator<'a>(self, key: &'a [u8]) -> Result<&'a [u8], PolicyError> {
        if self.includes_sequence {
            key.split_last_chunk::<8>()
                .map(|(user, _)| user)
                .ok_or(PolicyError::ShortInternalKey)
        } else {
            Ok(key)
        }
    }
}
