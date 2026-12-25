//! Complete synthetic SSTs from the two native builds in dicttable44.
use node115_db::{
    block_reader::{
        OfflineBlockReader,
        block_contents::{ContentsError, TableBlockError as Error},
        data_entries::read_data_entries,
        footer::TableFooter,
        stored_block::StoredBlockError::ChecksumMismatch,
    },
    rocks_db::BlockHandle,
};
use std::collections::BTreeSet;

const TABLES: &str =
    include_str!("../../../research/work-items/RE-009-i3910-dicttable44/fixtures.txt");
const NEGATIVE: &str =
    include_str!("../../../research/work-items/RE-009-i3910-dicttable44/negative.txt");
const SPECIAL: &str =
    include_str!("../../../research/work-items/RE-009-i3910-dicttable44/special.txt");
const ENCODED: &str =
    include_str!("../../../research/work-items/RE-009-i3910-dicttable44/encoded.txt");

fn bytes(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2));
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

struct Table<'a> {
    kind: &'a str,
    version: u32,
    tag: u8,
    handle: BlockHandle,
    file: Vec<u8>,
    expected: Vec<u8>,
    dictionary: bool,
}

fn table(row: &str) -> Table<'_> {
    let [kind, version, tag, offset, size, sst, plain, dictionary] =
        row.split_ascii_whitespace().collect::<Vec<_>>()[..]
    else {
        panic!("fixture")
    };
    let handle = BlockHandle {
        offset: offset.parse().unwrap(),
        size: size.parse().unwrap(),
    };
    let file = bytes(sst);
    let tag = tag.parse().unwrap();
    let version = version.parse().unwrap();
    assert_eq!(file[(handle.offset + handle.size) as usize], tag);
    assert_eq!(
        TableFooter::read_block_based(&file).unwrap().format_version,
        version
    );
    Table {
        kind,
        version,
        tag,
        handle,
        file,
        expected: bytes(plain),
        dictionary: dictionary != "-",
    }
}

#[test]
fn complete_tables_resolve_optional_dictionary_and_bound_output() {
    let mut cases = BTreeSet::new();
    for t in TABLES.lines().map(table) {
        assert!(cases.insert((t.version, t.tag, t.dictionary)));
        let reader = OfflineBlockReader::new(&t.file);
        let n = t.expected.len();
        let value = reader.read_table_data_block(t.handle, n).unwrap();
        assert_eq!(&*value, t.expected);
        assert_eq!(read_data_entries(&value).unwrap().len(), 2);
        assert_eq!(
            reader.read_checked_block_contents(t.handle, n).is_err(),
            t.dictionary
        );
        assert_eq!(
            reader.read_table_data_block(t.handle, n - 1),
            Err(Error::Contents(ContentsError::OutputLimit {
                size: n,
                limit: n - 1
            }))
        );
    }
    for v in 0..=5 {
        for tag in [4, 5, 7, 64] {
            for has in [false, true] {
                assert!(cases.remove(&(v, tag, has)));
            }
        }
    }
    assert!(cases.is_empty());
}

#[test]
fn checksum_scope_and_optional_handle_boundaries() {
    let mut cases = BTreeSet::new();
    for t in NEGATIVE.lines().chain(ENCODED.lines()).map(table) {
        assert!(cases.insert((t.version, t.tag, t.kind)));
        let reader = OfflineBlockReader::new(&t.file);
        let value = reader.read_table_data_block(t.handle, t.expected.len());
        match t.kind {
            "meta-checksum" => assert!(matches!(
                value,
                Err(Error::MetaIndex(ChecksumMismatch { .. }))
            )),
            "dict-checksum" | "dict-byte" | "dict-type" => assert!(matches!(
                value,
                Err(Error::Dictionary(ChecksumMismatch { .. }))
            )),
            "data-checksum" => {
                assert!(matches!(value, Err(Error::Stored(ChecksumMismatch { .. }))))
            }
            "meta-handle" | "dict-range" => assert_eq!(value, Err(Error::InvalidDictionaryHandle)),
            "meta-neighbor" | "meta-null" => assert!(matches!(
                value,
                Err(Error::Contents(
                    ContentsError::InvalidLz4 | ContentsError::InvalidZstd
                ))
            )),
            "dict-tagged" | "encoded" => {
                assert!(matches!(value, Err(Error::CompressedDictionary(_))))
            }
            // Substitution with a fresh checksum can change history silently.
            "dict-replaced" => assert_ne!(&*value.unwrap(), t.expected),
            // This handle read does not walk the index or properties.
            "props-checksum" | "index-checksum" => assert_eq!(&*value.unwrap(), t.expected),
            k => panic!("{k}"),
        }
    }
    assert_eq!(cases.len(), 53);
}

#[test]
fn external_sequence_override_and_no_checksum() {
    let mut seen = BTreeSet::new();
    for t in SPECIAL.lines().map(table) {
        assert!(seen.insert((t.kind, t.version)));
        let footer = TableFooter::read_block_based(&t.file).unwrap();
        assert_eq!(footer.checksum_type == 0, t.kind == "no-checksum");
        let result =
            OfflineBlockReader::new(&t.file).read_table_data_block(t.handle, t.expected.len());
        assert_eq!(&*result.unwrap(), t.expected);
    }
    assert_eq!(seen.len(), 7);
}

const FINALIZED: &str =
    include_str!("../../../research/work-items/RE-009-i3910-zdtrained44/fixtures.txt");
const TRAINED: &str =
    include_str!("../../../research/work-items/RE-009-i3910-zdtrained44/trained.txt");
const ENTROPY: &str =
    include_str!("../../../research/work-items/RE-009-i3910-zdtrained44/cases.txt");

#[test]
fn trained_and_finalized_dictionaries_in_complete_files() {
    for corpus in [FINALIZED, TRAINED] {
        let mut cases = BTreeSet::new();
        for t in corpus.lines().map(table) {
            assert!(t.dictionary);
            assert!(cases.insert((t.version, t.tag)));
            let reader = OfflineBlockReader::new(&t.file);
            let n = t.expected.len();
            let result = reader.read_table_data_block(t.handle, n).unwrap();
            assert_eq!(&*result, t.expected);
            assert!(reader.read_checked_block_contents(t.handle, n).is_err());
            assert_eq!(
                reader.read_table_data_block(t.handle, n - 1),
                Err(Error::Contents(ContentsError::OutputLimit {
                    size: n,
                    limit: n - 1
                }))
            );
        }
        for v in 0..=5 {
            for tag in [7, 64] {
                assert!(cases.remove(&(v, tag)));
            }
        }
        assert!(cases.is_empty());
    }
}

// A minimal data frame, optional dictionary, plain metaindex, and v5
// footer. Type zero makes each mutation independent of checksum logic.
fn assemble(frame: &[u8], dictionary: &[u8]) -> (Vec<u8>, BlockHandle) {
    fn append(file: &mut Vec<u8>, data: &[u8], tag: u8) -> BlockHandle {
        let handle = BlockHandle {
            offset: file.len() as u64,
            size: data.len() as u64,
        };
        file.extend(data);
        file.extend([tag, 0, 0, 0, 0]);
        handle
    }
    let mut file = Vec::new();
    let handle = append(&mut file, frame, 7);
    let mut meta = Vec::new();
    if !dictionary.is_empty() {
        let history = append(&mut file, dictionary, 0);
        let value = node115_block_handle_codec::encode(history);
        meta.extend([0, 24, value.len() as u8]);
        meta.extend(b"rocksdb.compression_dict");
        meta.extend(value);
    }
    meta.extend([0, 0, 0, 0, 1, 0, 0, 0]);
    let index = append(&mut file, &meta, 0);
    let mut footer = vec![0];
    footer.extend(node115_block_handle_codec::encode(index));
    footer.resize(41, 0);
    footer.extend(5u32.to_le_bytes());
    footer.extend(0x88e241b785f4cff7u64.to_le_bytes());
    file.extend(footer);
    (file, handle)
}

#[test]
fn dictionary_ids_huffman_fse_and_repeat_offsets() {
    let mut seen = BTreeSet::new();
    for line in ENTROPY.lines() {
        let [
            "case",
            label,
            source,
            history,
            capacity,
            status,
            _,
            plain,
            "0",
        ] = line.split_ascii_whitespace().collect::<Vec<_>>()[..]
        else {
            panic!("case format")
        };
        assert!(seen.insert(label));
        let dict = if history == "-" {
            Vec::new()
        } else {
            bytes(history)
        };
        let (file, handle) = assemble(&bytes(source), &dict);
        let decoded =
            OfflineBlockReader::new(&file).read_table_data_block(handle, capacity.parse().unwrap());
        match status {
            "ok" => assert_eq!(
                &*decoded.unwrap_or_else(|e| panic!("{label} {e:?}")),
                bytes(plain),
                "{label}"
            ),
            "codec-error" => assert_eq!(
                decoded,
                Err(Error::Contents(ContentsError::InvalidZstd)),
                "{label}"
            ),
            _ => panic!("{label} unexpected result {status}"),
        }
    }
    assert_eq!(seen.len(), 37);
}

#[test]
fn framing_and_metadata_errors_are_distinct_from_inner_codec_errors() {
    let (file, handle) = assemble(&[0x80], b"raw history");
    let read = |file: &[u8]| {
        OfflineBlockReader::new(file)
            .read_table_data_block(handle, 0)
            .map(|_| ())
    };
    assert_eq!(
        read(&file),
        Err(Error::Contents(ContentsError::InvalidZstd))
    );
    let meta = TableFooter::read_block_based(&file).unwrap().metaindex;
    let at = meta.offset as usize;
    let trailer = at + meta.size as usize;
    let mut bad = file.clone();
    bad[trailer] = 7;
    assert_eq!(read(&bad), Err(Error::CompressedMetaIndex(7)));
    bad[trailer + 1] = 1;
    assert!(matches!(
        read(&bad),
        Err(Error::MetaIndex(ChecksumMismatch { .. }))
    ));
    // A damaged data frame takes priority over both metadata failures.
    bad[handle.size as usize + 1] = 1;
    assert!(matches!(
        read(&bad),
        Err(Error::Stored(ChecksumMismatch { .. }))
    ));
    // A checksum-valid reference may still overlap data, its trailer,
    // the metaindex, or the beginning of the footer.
    for offset in [0, 1, 5, at, trailer + 5] {
        let mut bad = file.clone();
        bad[at + 3 + b"rocksdb.compression_dict".len()] = offset as u8;
        assert_eq!(read(&bad), Err(Error::InvalidDictionaryHandle));
    }
    let mut bad = file.clone();
    let footer = bad.len() - 53;
    bad[footer + 1] = 5;
    assert_eq!(read(&bad), Err(Error::InvalidMetaIndex));
    let mut bad = file.clone();
    bad[footer + 2] += 1;
    assert!(read(&bad).is_err());
    // Every proper prefix, even one ending exactly at a trailer, fails.
    for end in 0..file.len() {
        assert!(matches!(
            read(&file[..end]),
            Err(Error::Footer(_) | Error::Contents(ContentsError::MissingTrailer))
        ));
    }
}
