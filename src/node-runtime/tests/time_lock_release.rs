//! Metadata of a visor release, as `0x1585990` and `0x1586d10` read it.
use net_utils::WireSignature;
use node_runtime::time_lock::{ReleaseFiles, VisorKind};
use node_runtime::{Chain, NodeError};
use node115_abci::blake3::blake3_hash;

use VisorKind::{HlVisor, PublisherVisor};

/// Two of the four Mainnet signers are not enough. Three are.
const FIRST: [[u8; 20]; 4] = [
    *b"\x26\x32\x94\x03\x94\x13\xb9\x6d\x25\xe4\x17\x3a\x5f\x75\x99\xf8\xb3\x80\x15\x04",
    *b"\x58\xe1\xb0\xe6\x3c\x90\x5d\x59\x82\x32\x4f\xcd\x91\x08\x58\x26\x23\xb8\x13\x2e",
    *b"\xda\x68\x16\xdf\x55\x2c\x3f\x9e\x0f\xb6\x49\x79\xfb\x35\x78\x00\xd6\x90\xd7\x9b",
    *b"\xef\x23\x64\xdb\x5d\xb6\xf5\x53\x9a\xa0\xbc\x11\x17\x71\xa9\x4e\xe4\x76\x37\xfc",
];
const SECOND: [u8; 20] = *b"\x5f\xd0\x3b\x40\xf2\x7b\xfb\x3b\xa5\xcd\xd1\x0b\xd7\x0f\x8d\xb3\x3a\x88\xa0\x52";

fn upload(content: &str, first: u8, second: u8) -> String {
    let rows = |from: u8, count: u8| {
        (from..from + count)
            .map(|r| format!(r#"{{"r":"{r:#x}","s":"0x1","v":27}}"#))
            .collect::<Vec<_>>()
            .join(",")
    };
    format!(
        "\n{{\"hvs\": {{\"hyperliquid_index\": 7, \"c\": {content}}}, \"a\": [{}], \"b\": [{}]}}\n",
        rows(1, first),
        rows(0x11, second)
    )
}

/// Recovery is replaced: the r value of a row picks its signer.
fn read(kind: VisorKind, text: &str, index: u64, signed: &str) -> Result<[u8; 32], String> {
    let digest = blake3_hash(signed.as_bytes());
    let recover = |row: &WireSignature, message: &[u8; 32]| {
        assert_eq!(*message, digest);
        match row.to_bytes()[0] {
            r @ 1..=4 => Some(FIRST[usize::from(r) - 1]),
            0x11 => Some(SECOND),
            _ => None,
        }
    };
    kind.metadata_hash(text, Chain::Mainnet, index, recover)
        .map_err(|error| match error {
            NodeError::Config(text) => text,
            other => panic!("{other:?}"),
        })
}

#[test]
fn a_hash_needs_both_lists_the_right_content_and_the_index() {
    let hash = "0xab".to_owned() + &"cd".repeat(31);
    let mut bytes = [0xcd; 32];
    bytes[0] = 0xab;
    let visor = format!(r#"{{"VisorMetadata":{{"bh":"{hash}"}}}}"#);
    let publisher =
        |name: &str| format!(r#"{{"PublisherBinaryMetadata":{{"n":"{name}","bh":"{hash}"}}}}"#);
    let node = format!(r#"{{"NodeMetadata":{{"hv":1,"bh":"{hash}"}}}}"#);
    let invalid = |text: &str| Err(text.to_owned());
    for (kind, content, first, second, index, expected) in [
        (HlVisor, visor.clone(), 3, 1, 7, Ok(bytes)),
        (HlVisor, visor.clone(), 4, 2, 7, Ok(bytes)),
        (HlVisor, visor.clone(), 2, 1, 7, invalid("invalid signatures (a)")),
        (HlVisor, visor.clone(), 0, 1, 7, invalid("invalid signatures (a)")),
        (HlVisor, visor.clone(), 3, 0, 7, invalid("invalid signatures (b)")),
        (HlVisor, visor.clone(), 3, 1, 8, invalid("invalid index: 7 != 8")),
        (HlVisor, publisher("visor"), 3, 1, 7, invalid("invalid content")),
        // The content is read before the index is compared.
        (HlVisor, node.clone(), 3, 1, 8, invalid("invalid content")),
        (PublisherVisor, publisher("visor"), 3, 1, 7, Ok(bytes)),
        (PublisherVisor, visor, 3, 1, 7, invalid("invalid content")),
        (PublisherVisor, node, 3, 1, 7, invalid("invalid content")),
        (
            PublisherVisor,
            publisher("bridge-voter"),
            3,
            1,
            7,
            invalid("unexpected publisher binary: bridge-voter"),
        ),
        (PublisherVisor, publisher("bridge-voter"), 3, 1, 8, invalid("invalid index: 7 != 8")),
        (PublisherVisor, publisher("bridge-voter"), 3, 0, 7, invalid("invalid signatures (b)")),
    ] {
        let signed = format!(r#"{{"hyperliquid_index":7,"c":{content}}}"#);
        let text = upload(&content, first, second);
        assert_eq!(read(kind, &text, index, &signed), expected, "{kind:?} {content} {first} {second} {index}");
    }
}

#[test]
fn a_document_that_is_not_an_upload_or_has_a_short_hash_is_refused() {
    for text in ["", "null", "404 page not found", r#"{"hvs":{},"a":[]}"#] {
        assert!(HlVisor.metadata_hash(text, Chain::Mainnet, 7, |_, _| unreachable!()).is_err());
    }
    let content = r#"{"VisorMetadata":{"bh":"0xabcd"}}"#;
    let signed = format!(r#"{{"hyperliquid_index":7,"c":{content}}}"#);
    let error = read(HlVisor, &upload(content, 3, 1), 7, &signed).unwrap_err();
    assert!(error.contains("64 hex digits"), "{error}");
}

#[test]
fn the_files_of_a_release() {
    let dir = "visor_staging_NOT_READY_FOR_USE";
    let publisher = format!("validator-publisher/{dir}");
    assert_eq!(
        HlVisor.release_files(12),
        ReleaseFiles {
            metadata: format!("{dir}/12/visor_metadata.json"),
            binary: format!("{dir}/12/hl-visor"),
            signed: true,
        }
    );
    assert_eq!(
        PublisherVisor.release_files(12),
        ReleaseFiles {
            metadata: format!("{publisher}/12_metadata.json"),
            binary: format!("{publisher}/12"),
            signed: false,
        }
    );
    assert_eq!(VisorKind::of_staging(dir), Some(HlVisor));
    assert_eq!(VisorKind::of_staging(&publisher), Some(PublisherVisor));
    assert_eq!(VisorKind::of_staging("staging"), None);
}
