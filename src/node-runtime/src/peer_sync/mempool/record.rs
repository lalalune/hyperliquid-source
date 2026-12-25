//! JSON record at #115 0x5a80250. The borrowed action slice remains live
//! until serialization finishes. The queue still owns the original bytes.

use serde::{Serialize, Serializer};

#[derive(Serialize)]
pub(super) struct Record<'a, A> {
    pub(super) tx_hash: Fixed<32>,
    pub(super) signed_actions: &'a [SignedAction<A>],
}

#[derive(Serialize)]
pub(super) struct Signature {
    pub(super) r: Integer,
    pub(super) s: Integer,
    pub(super) v: u8,
}

pub struct SignedAction<A> {
    pub action: A,
    pub(super) signature: Signature,
    pub(super) vault_address: Option<Fixed<20>>,
    pub is_frontend: bool,
    pub nonce: u64,
    pub expires_after: Option<u64>,
}

impl<A> SignedAction<A> {
    /// Recoverable ECDSA signature in `#115` native little-endian `(r_le, s_le, v)` layout
    /// (`0x38d87d5..0x38d883e` limbs serialized in little-endian order for `0x1536a90`).
    pub fn signature_le(&self) -> [u8; 65] {
        let mut out = [0u8; 65];
        for (i, word) in self.signature.r.0.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_le_bytes());
        }
        for (i, word) in self.signature.s.0.iter().enumerate() {
            out[32 + i * 8..32 + (i + 1) * 8].copy_from_slice(&word.to_le_bytes());
        }
        out[64] = self.signature.v;
        out
    }

    /// Optional 20-byte vault / sub-account address carried by this signed action.
    pub fn vault_address(&self) -> Option<[u8; 20]> {
        self.vault_address.as_ref().map(|v| v.0)
    }
}

// The decoder places the action before the signature in memory.
// 0x5923350 emits the signature first and omits absent optional fields.
impl<A: Serialize> Serialize for SignedAction<A> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        // Keep length calculation separate so serializers that ignore a
        // nonzero count can test each field only when they reach it.
        #[inline(never)]
        fn field_count<A>(v: &SignedAction<A>) -> usize {
            3 + usize::from(v.vault_address.is_some())
                + usize::from(v.is_frontend)
                + usize::from(v.expires_after.is_some())
        }
        let count = field_count(self);
        let mut st = s.serialize_struct("SignedAction", count)?;
        st.serialize_field("signature", &self.signature)?;
        if self.vault_address.is_some() {
            st.serialize_field("vaultAddress", &self.vault_address)?;
        }
        st.serialize_field("action", &self.action)?;
        if self.is_frontend {
            st.serialize_field("isFrontend", &self.is_frontend)?;
        }
        st.serialize_field("nonce", &self.nonce)?;
        if self.expires_after.is_some() {
            st.serialize_field("expiresAfter", &self.expires_after)?;
        }
        st.end()
    }
}

pub struct Fixed<const N: usize>(pub [u8; N]);

// 0x38d87d5..0x38d883e stores least-significant limbs first.
pub(super) struct Integer([u64; 4]);

impl Integer {
    pub(super) fn from_be(bytes: &[u8; 32]) -> Self {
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
