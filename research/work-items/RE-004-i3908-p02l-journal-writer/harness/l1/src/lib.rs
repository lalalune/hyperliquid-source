#![allow(dead_code)]
//! Journal types of the node state (upstream crate of the writers).
use chrono::{DateTime, NaiveDateTime, Utc};
use node115_base::time::Sample;
use std::hint::black_box;

pub type User = [u8; 20];
pub type Hash = [u8; 32];

/// Event body (0xf0 B): stand-in for a large enum of owned events (its drop 0x51c1f00 is 4,179 B).
pub enum Body {
    V0(String, Vec<String>),
    V1(String, Vec<String>),
    V2(String, Vec<String>),
    V3(String, Vec<String>),
    V4(String, Vec<String>),
    V5(String, Vec<String>),
    V6(String, Vec<String>),
    V7(String, Vec<String>),
    V8(String, Vec<String>),
    V9(String, Vec<String>),
    V10(String, Vec<String>),
    V11(String, Vec<String>),
    V12(String, Vec<String>),
    V13(String, Vec<String>),
    V14(String, Vec<String>),
    V15(String, Vec<String>),
    V16(String, Vec<String>),
    V17(String, Vec<String>),
    V18(String, Vec<String>),
    V19(String, Vec<String>),
    V20(String, Vec<String>),
    V21(String, Vec<String>),
    V22(String, Vec<String>),
    V23(String, Vec<String>),
    V24(String, Vec<String>),
    V25(String, Vec<String>),
    V26(String, Vec<String>),
    V27(String, Vec<String>),
    V28(String, Vec<String>),
    V29(String, Vec<String>),
    Words([u64; 29]),
    Dyn(Box<dyn core::any::Any + Send>),
}

/// Journal record (0x130 B).
pub struct Entry {
    pub user: User,
    pub id: u64,
    pub hash: Hash,
    pub body: Body,
}
const _: () = { assert!(core::mem::offset_of!(Entry, body) == 0); assert!(core::mem::offset_of!(Entry, id) == 0xf0); assert!(core::mem::offset_of!(Entry, hash) == 0xf8); assert!(core::mem::offset_of!(Entry, user) == 0x118); };

/// Journal record with block context, lent to the timed writer.
pub struct TimedEntry {
    pub entry: Entry,
    pub stamp: Sample,
    pub block_time: NaiveDateTime,
    pub height: u64,
}
const _: () = { assert!(core::mem::offset_of!(TimedEntry, entry) == 0); assert!(core::mem::offset_of!(TimedEntry, height) == 0x130); assert!(core::mem::offset_of!(TimedEntry, stamp) == 0x138); assert!(core::mem::offset_of!(TimedEntry, block_time) == 0x144); };

pub enum Mode {
    Direct,
    Buffer(Vec<Entry>),
    Timed,
}

/// Second log at +0x928 (0xc8 B).
#[repr(C)]
pub struct Journal {
    pub name: String,
    pub words: [u64; 19],
    pub mode: Mode,
}

pub struct Src(pub [u64; 8]);


/// Buffered journal append; ThinLTO imports it into the writer.
pub fn push_entry(entries: &mut Vec<Entry>, entry: Entry) {
    entries.push(entry);
}
