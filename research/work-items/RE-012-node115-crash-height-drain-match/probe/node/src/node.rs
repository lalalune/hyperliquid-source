use serde::{Serialize, Serializer, ser::SerializeStruct};
use std::sync::Arc;

pub struct Tx(pub Box<dyn std::any::Any + Send>);
impl Serialize for Tx { fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(std::hint::black_box(1)) } }
pub struct Block { pub txs: Vec<u8>, pub a: String, pub b: Vec<Tx>, pub t: u64, pub r: u64 }

#[derive(Serialize)]
pub enum Resps { A { f: u8, v: Vec<u64>, w: u64 }, B { f: u8, s: String, w: u64 }, None }

impl Serialize for Block {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if std::hint::black_box(self.t) == 3 { return Err(serde::ser::Error::custom("bad block")); }
        let mut st = s.serialize_struct("Block", 5)?;
        st.serialize_field("txs", &self.txs)?;
        st.serialize_field("a", &self.a)?;
        st.serialize_field("b", &self.b)?;
        st.serialize_field("t", &self.t)?;
        st.serialize_field("r", &self.r)?;
        st.end()
    }
}

pub struct AbciRecord { pub abci_block: Block, pub resps: Resps, pub height: u64 }

impl Serialize for AbciRecord {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("AbciRecord", 3)?;
        st.serialize_field("abci_block", &self.abci_block)?;
        st.serialize_field("resps", &self.resps)?;
        st.serialize_field("height", &self.height)?;
        st.end()
    }
}

#[repr(C)]
pub struct Node {
    pub pad0: [u64; 0x580 / 8],
    pub sink: ext::Sink,
    pub pad1: [u64; (0x5f8 - 0x5c0) / 8],
    pub pending: Option<Block>,
    pub pad2: [u64; (0x6a0 - 0x650) / 8],
    pub ctx: Arc<ext::State>,
}

const _: () = assert!(std::mem::offset_of!(Node, pending) == 0x5f8);
const _: () = assert!(std::mem::offset_of!(Node, ctx) == 0x6a0);
const _: () = assert!(std::mem::size_of::<AbciRecord>() == 0x88);
const _: () = assert!(std::mem::offset_of!(AbciRecord, height) == 0x80);

// More users of the error's drop in this codegen unit, so that it stays out of line.
#[inline(never)]
pub fn io0(e: std::io::Error) { std::hint::black_box(&e); }
#[inline(never)]
pub fn io1(e: std::io::Error) { std::hint::black_box(&e); }
#[inline(never)]
pub fn io2(e: std::io::Error) { std::hint::black_box(&e); }
impl Node {
    pub fn drain_crash(&mut self) {
        if let Some(abci_block) = self.pending.take() {
            let height = self.ctx.read(ext::Key::Static("crash_height"));
            let record = AbciRecord { abci_block, resps: Resps::None, height };
            let _bytes = serde_json::to_vec(&record).unwrap_or_default();
            self.sink.write(height, &record);
        }
    }
}
