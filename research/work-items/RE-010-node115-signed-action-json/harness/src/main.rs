//! Signed action JSON writer of node #115 (0x5923350 and 0x2d3dd50).
//!
//! The memory layout follows src/node-runtime/src/peer_sync/mempool/record.rs:
//! expires_after +0x0, action +0x10 (240 bytes), signature +0x100, nonce +0x148,
//! vault_address tag +0x150, is_frontend +0x165, size 0x168. JSON emits the
//! fields in a different order (signature first), so the impl is written by hand.
//! Act only stands in for the 240-byte, 8-aligned action payload: its writer is
//! a separate function that the compared body calls through a relocation.

use serde::ser::SerializeStruct;
use serde::{Serialize, Serializer};

#[derive(Serialize)]
pub struct Signature {
    pub r: Integer,
    pub s: Integer,
    pub v: u8,
}

pub struct SignedAction<A> {
    pub action: A,
    pub signature: Signature,
    pub vault_address: Option<Fixed<20>>,
    pub is_frontend: bool,
    pub nonce: u64,
    pub expires_after: Option<u64>,
}

impl<A: Serialize> Serialize for SignedAction<A> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        // The count is computed out of line, as in record.rs; serde_json ignores it, so
        // the call disappears and no field is read before the opening brace.
        #[inline(never)]
        fn field_count<A>(v: &SignedAction<A>) -> usize {
            3 + usize::from(v.vault_address.is_some()) + usize::from(v.is_frontend) + usize::from(v.expires_after.is_some())
        }
        let mut st = s.serialize_struct("SignedAction", field_count(self))?;
        // The field references are bound after serialize_struct; #115 computes the address
        // of vault_address and is_frontend before testing them (lea, then cmp [reg], 1).
        let SignedAction { action, signature, vault_address, is_frontend, nonce, expires_after } = self;
        st.serialize_field("signature", signature)?;
        if vault_address.is_some() {
            st.serialize_field("vaultAddress", vault_address)?;
        }
        st.serialize_field("action", action)?;
        // Same test as serde skip_serializing_if = "std::ops::Not::not".
        if !std::ops::Not::not(is_frontend) {
            st.serialize_field("isFrontend", is_frontend)?;
        }
        st.serialize_field("nonce", nonce)?;
        if expires_after.is_some() {
            st.serialize_field("expiresAfter", expires_after)?;
        }
        st.end()
    }
}

#[derive(Serialize)]
pub struct Act {
    pub a: [u64; 29],
    pub b: u64,
}

#[inline(never)]
pub fn one(v: &mut Vec<u8>, x: &SignedAction<Act>) {
    let mut s = serde_json::Serializer::new(v);
    x.serialize(&mut s).unwrap();
}

#[inline(never)]
pub fn many(v: &mut Vec<u8>, x: &[SignedAction<Act>]) {
    let mut s = serde_json::Serializer::new(v);
    x.serialize(&mut s).unwrap();
}

fn main() {
    let n = std::env::args().count() as u64;
    let x = SignedAction {
        action: Act { a: [n; 29], b: n },
        signature: Signature { r: Integer::from_be(&[n as u8; 32]), s: Integer::from_be(&[1; 32]), v: 27 },
        vault_address: if n > 2 { Some(Fixed([n as u8; 20])) } else { None },
        is_frontend: n > 3,
        nonce: n,
        expires_after: if n > 1 { Some(n) } else { None },
    };
    let mut v = Vec::new();
    one(&mut v, &x);
    many(&mut v, std::slice::from_ref(&x));
    assert_eq!(std::mem::size_of::<SignedAction<Act>>(), 0x168);
    println!("{}", String::from_utf8_lossy(&v));
}

pub struct Fixed<const N: usize>(pub [u8; N]);

// 0x38d87d5..0x38d883e stores least-significant limbs first.
pub struct Integer([u64; 4]);

impl Integer {
    pub fn from_be(bytes: &[u8; 32]) -> Self {
        let (chunks, _) = bytes.as_chunks::<8>();
        Self(std::array::from_fn(|i| u64::from_be_bytes(chunks[3 - i])))
    }
}

// 0x4e1c250 keeps both nibbles per byte. 0x4e1c600 trims to
// the first nonzero nibble or a single zero.
fn hex<S: Serializer, const N: usize>(
    bytes: &[u8; N],
    trim: bool,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    const { assert!(N > 0 && N <= 32) };
    const DIGITS: &[u8] = b"0123456789abcdef";
    let mut text = [0; 66];
    let mut start = text.len();
    for &byte in bytes.iter().rev() {
        start -= 2;
        text[start] = DIGITS[(byte >> 4) as usize];
        text[start + 1] = DIGITS[(byte & 15) as usize];
    }
    if trim {
        while start + 1 < text.len() && text[start] == b'0' {
            start += 1;
        }
    }
    text[start - 2..start].copy_from_slice(b"0x");
    serializer.serialize_str(std::str::from_utf8(&text[start - 2..]).unwrap())
}

impl<const N: usize> Serialize for Fixed<N> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        hex(&self.0, false, s)
    }
}

impl Serialize for Integer {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut bytes = [0; 32];
        for (i, out) in bytes.chunks_exact_mut(8).enumerate() {
            let word = self.0[3 - i];
            out.copy_from_slice(&word.to_be_bytes());
        }
        hex(&bytes, true, s)
    }
}
