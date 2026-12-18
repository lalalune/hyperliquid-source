//! RE-009 #3923. Static compiler probe for the compact ABCI digest record.
#![allow(dead_code)]
use serde::{Serialize, Serializer};
use std::hint::black_box;
#[cfg(stock)]
type Json<'a> = &'a mut serde_json::Serializer<&'a mut Vec<u8>>;
#[cfg(not(stock))]
type Json<'a> = &'a mut serde_json::Serializer<&'a mut Vec<u8>, Format>;
struct Hash([u8; 32]);
impl Serialize for Hash {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        impl_serde::serialize::serialize_raw(&mut [0; 66], &self.0, s)
    }
}
#[derive(Serialize)]
#[serde(untagged)]
enum Tree {
    Leaf(Hash),
    Nested(Vec<(u64, Tree)>),
}
#[derive(Serialize)]
struct Hashes<'a> {
    height: u64,
    abci_digest: Hash,
    exchange_abci_hash: &'a Tree,
}
struct Quoted(u64);
impl Serialize for Quoted {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&self.0)
    }
}
#[inline(never)]
pub fn main() {
    black_box(Hashes::serialize::<Json> as *const ());
    black_box(Vec::<u64>::reserve as *const ());

    black_box(Quoted::serialize::<Json> as *const ());
    #[cfg(stock)]
    black_box(
        u64::serialize::<&mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter>>
            as *const (),
    );
}

// Keep the decimal formatter callable independently, as in the target.
struct Format;
#[inline(never)]
fn decimal<N: itoa::Integer>(n: N, buf: &mut itoa::Buffer) -> &str {
    buf.format(n)
}
impl serde_json::ser::Formatter for Format {
    #[inline]
    fn write_u64<W: ?Sized + std::io::Write>(&mut self, w: &mut W, n: u64) -> std::io::Result<()> {
        w.write_all(decimal(n, &mut itoa::Buffer::new()).as_bytes())
    }
}

const _: () = {
    assert!(size_of::<Tree>() == 40 && size_of::<(u64, Tree)>() == 48);
    assert!(std::mem::offset_of!((u64, Tree), 1) == 8);
    assert!(std::mem::offset_of!(Hashes, exchange_abci_hash) == 0);
    assert!(std::mem::offset_of!(Hashes, height) == 8);
    assert!(std::mem::offset_of!(Hashes, abci_digest) == 16);
};

// Mirror the ordered tree in node115-abci's checkpoint_execution test.
#[test]
fn compact_record() {
    let tree = Tree::Nested(vec![
        (u64::MAX, Tree::Nested(vec![])),
        (3, Tree::Leaf(Hash([0xab; 32]))),
    ]);
    let rec = Hashes {
        height: 0,
        abci_digest: Hash([0; 32]),
        exchange_abci_hash: &tree,
    };
    let mut bytes = Vec::new();
    rec.serialize(&mut serde_json::Serializer::with_formatter(
        &mut bytes, Format,
    ))
    .unwrap();
    assert_eq!(bytes, format!(
        r#"{{"height":0,"abci_digest":"0x{}","exchange_abci_hash":[[18446744073709551615,[]],[3,"0x{}"]]}}"#,
        "00".repeat(32), "ab".repeat(32)
    ).as_bytes());
    assert_eq!(bytes, serde_json::to_vec(&rec).unwrap());
}
