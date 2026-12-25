//! The optional RocksDB compression dictionary. Node #115 initializes the
//! name at 0x618abc0 and looks up its handle at 0x611ed09.
use super::{BlockHandle, OfflineBlockReader, TableBlockError, TableFooter};
use TableBlockError::{InvalidDictionaryHandle, InvalidMetaIndex};
use node115_block_handle_codec::{InputSlice, decode_into, decode_varint64};

const KEY: &[u8] = b"rocksdb.compression_dict";

// MetaIndexBuilder restarts at every entry. Borrow each key and value so a
// malicious length, count, or prefix cannot force a metadata allocation.
fn length(input: &mut &[u8]) -> Option<usize> {
    let (value, used) = decode_varint64(&input[..input.len().min(5)], 0)?;
    *input = &input[used..];
    Some(u32::try_from(value).ok()? as usize)
}

#[derive(Default)]
pub(super) struct MetaIndex<'a> {
    dictionary: Option<&'a [u8]>,
    properties: Option<&'a [u8]>,
    stats: Option<&'a [u8]>,
    range: Option<&'a [u8]>,
    prefixes: Option<&'a [u8]>,
    hash_metadata: Option<&'a [u8]>,
}

// DecodeFrom consumes only the pair of varints. A null handle with a
// further zero byte still denotes an absent block.
fn handle(
    value: Option<&[u8]>,
    error: TableBlockError,
) -> Result<Option<BlockHandle>, TableBlockError> {
    let Some(value) = value else { return Ok(None) };
    let mut decoded = BlockHandle::default();
    if !decode_into(&mut decoded, &mut InputSlice::new(value)).is_ok() {
        return Err(error);
    }
    Ok((decoded.offset != 0 || decoded.size != 0).then_some(decoded))
}

impl MetaIndex<'_> {
    pub(super) fn dictionary(&self) -> Result<Option<BlockHandle>, TableBlockError> {
        handle(self.dictionary, InvalidDictionaryHandle)
    }
    pub(super) fn properties(&self) -> Result<Option<BlockHandle>, TableBlockError> {
        // #115 0x6183faf: try the legacy key only when the new key is absent.
        handle(self.properties.or(self.stats), InvalidMetaIndex)
    }
    pub(super) fn hash_parts(&self) -> Option<(BlockHandle, BlockHandle)> {
        let prefixes = handle(self.prefixes, InvalidMetaIndex).ok()??;
        let metadata = handle(self.hash_metadata, InvalidMetaIndex).ok()??;
        Some((prefixes, metadata))
    }
    pub(super) fn ranges(&self) -> Result<Option<BlockHandle>, TableBlockError> {
        handle(self.range, InvalidMetaIndex)
    }
}

fn parse(meta: &[u8]) -> Result<MetaIndex<'_>, TableBlockError> {
    let (body, tail) = meta.split_last_chunk::<4>().ok_or(InvalidMetaIndex)?;
    let count = u32::from_le_bytes(*tail);
    if count == 0 || count & 0x8000_0000 != 0 {
        return Err(InvalidMetaIndex);
    }
    let bytes = (count as usize).checked_mul(4).ok_or(InvalidMetaIndex)?;
    let (mut entries, offsets) =
        body.split_at(body.len().checked_sub(bytes).ok_or(InvalidMetaIndex)?);
    let size = entries.len();
    if size == 0 && offsets == [0; 4] {
        return Ok(MetaIndex::default());
    }
    let mut found = MetaIndex::default();
    let mut previous = None;
    for offset in offsets.chunks_exact(4) {
        if u32::from_le_bytes(offset.try_into().unwrap()) as usize != size - entries.len()
            || length(&mut entries) != Some(0)
        {
            return Err(InvalidMetaIndex);
        }
        let key_len = length(&mut entries).ok_or(InvalidMetaIndex)?;
        let value_len = length(&mut entries).ok_or(InvalidMetaIndex)?;
        let (key, rest) = entries.split_at_checked(key_len).ok_or(InvalidMetaIndex)?;
        let (value, rest) = rest.split_at_checked(value_len).ok_or(InvalidMetaIndex)?;
        if previous.is_some_and(|p| p >= key) {
            return Err(InvalidMetaIndex);
        }
        previous = Some(key);
        entries = rest;
        match key {
            KEY => found.dictionary = Some(value),
            b"rocksdb.properties" => found.properties = Some(value),
            b"rocksdb.stats" => found.stats = Some(value),
            b"rocksdb.range_del" => found.range = Some(value),
            b"rocksdb.hashindex.prefixes" => found.prefixes = Some(value),
            b"rocksdb.hashindex.metadata" => found.hash_metadata = Some(value),
            _ => {}
        }
    }
    if !entries.is_empty() {
        return Err(InvalidMetaIndex);
    }
    Ok(found)
}

pub(super) fn precedes(first: BlockHandle, second: BlockHandle) -> bool {
    first
        .offset
        .checked_add(first.size)
        .and_then(|end| end.checked_add(5))
        .is_some_and(|end| end <= second.offset)
}

impl<'a> OfflineBlockReader<'a> {
    pub(super) fn table_metadata(
        &self,
        footer: &TableFooter,
    ) -> Result<MetaIndex<'a>, TableBlockError> {
        let index = footer.metaindex;
        let meta = self
            .read_stored_block(index, footer.checksum_type)
            .map_err(TableBlockError::MetaIndex)?;
        // A valid frame must leave enough room for this complete footer.
        let (_, suffix) = self.trailer(index).map_err(|_| InvalidMetaIndex)?;
        TableFooter::read_block_based(suffix).map_err(|_| InvalidMetaIndex)?;
        if meta.compression != 0 {
            return Err(TableBlockError::CompressedMetaIndex(meta.compression));
        }
        parse(meta.payload)
    }

    pub(super) fn compression_dictionary(
        &self,
        footer: &TableFooter,
        data: BlockHandle,
    ) -> Result<&'a [u8], TableBlockError> {
        let index = footer.metaindex;
        if !precedes(data, index) {
            return Err(InvalidMetaIndex);
        }
        let Some(handle) = self.table_metadata(footer)?.dictionary()? else {
            return Ok(&[]);
        };
        if !precedes(handle, index) || !(precedes(data, handle) || precedes(handle, data)) {
            return Err(InvalidDictionaryHandle);
        }
        let block = self
            .read_stored_block(handle, footer.checksum_type)
            .map_err(TableBlockError::Dictionary)?;
        // The writer emits a plain block. For a compressed dictionary the
        // cache-fill and uncached paths can interpret different histories.
        if block.compression != 0 {
            return Err(TableBlockError::CompressedDictionary(block.compression));
        }
        Ok(block.payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup(meta: &[u8]) -> Result<Option<BlockHandle>, TableBlockError> {
        parse(meta)?.dictionary()
    }

    #[test]
    fn legacy_properties_fallback_requires_absence() {
        let old = (b"rocksdb.stats".as_slice(), &[3, 7][..]);
        let current = b"rocksdb.properties".as_slice();
        let selected = |bytes: &[u8]| parse(bytes)?.properties();
        assert_eq!(
            selected(&block(&[old])).unwrap(),
            Some(BlockHandle { offset: 3, size: 7 })
        );
        assert_eq!(selected(&block(&[(current, &[0, 0]), old])), Ok(None));
        assert_eq!(
            selected(&block(&[(current, &[3]), old])),
            Err(InvalidMetaIndex)
        );
        assert_eq!(
            selected(&block(&[(current, &[1, 2, 3]), old])).unwrap(),
            Some(BlockHandle { offset: 1, size: 2 })
        );
    }

    fn block(rows: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut block = Vec::new();
        let mut offsets = Vec::new();
        for (key, value) in rows {
            offsets.extend_from_slice(&(block.len() as u32).to_le_bytes());
            block.extend([0, key.len() as u8, value.len() as u8]);
            block.extend_from_slice(key);
            block.extend_from_slice(value);
        }
        block.extend(offsets);
        block.extend((rows.len() as u32).to_le_bytes());
        block
    }

    #[test]
    fn exact_key_and_null_handle() {
        let encoded = &[0xb7, 1, 0x80, 1];
        let want = BlockHandle {
            offset: 183,
            size: 128,
        };
        let meta = block(&[
            (b"prefix", b"x"),
            (KEY, encoded),
            (b"rocksdb.properties", b""),
        ]);
        assert_eq!(lookup(&meta), Ok(Some(want)));
        assert_eq!(lookup(&block(&[(KEY, &[0, 0, 0])])), Ok(None));
        assert_eq!(
            lookup(&block(&[(b"rocksdb.compression_dicu", encoded)])),
            Ok(None)
        );
        assert_eq!(lookup(&[0, 0, 0, 0, 1, 0, 0, 0]), Ok(None));
        assert_eq!(
            lookup(&block(&[(KEY, &[0x80])])),
            Err(InvalidDictionaryHandle)
        );
        assert_eq!(
            lookup(&block(&[(KEY, &[1, 0x80])])),
            Err(InvalidDictionaryHandle)
        );
    }

    #[test]
    fn malformed_restart_structure_and_order_are_rejected() {
        let mut meta = block(&[(KEY, &[3, 9]), (b"rocksdb.properties", &[0, 0])]);
        for i in 0..meta.len() {
            assert!(lookup(&meta[..i]).is_err(), "cut {i}");
        }
        for i in [
            0,
            1,
            2,
            meta.len() - 12,
            meta.len() - 8,
            meta.len() - 4,
            meta.len() - 1,
        ] {
            meta[i] ^= 0x80;
            assert!(lookup(&meta).is_err(), "offset {i}");
            meta[i] ^= 0x80;
        }
        for rows in [
            [(KEY, &[0, 0][..]), (KEY, &[0, 0][..])],
            [(KEY, &[0, 0][..]), (b"before".as_slice(), &[0, 0][..])],
        ] {
            assert_eq!(lookup(&block(&rows)), Err(InvalidMetaIndex));
        }
        assert_eq!(lookup(&[0xff; 12]), Err(InvalidMetaIndex));
    }
}
