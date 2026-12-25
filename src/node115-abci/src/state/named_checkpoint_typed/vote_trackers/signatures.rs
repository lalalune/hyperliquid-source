//! Slots 56 and 57. Digest bytes are in display order. The two signature
//! words are little-endian in the root visitor's 72-byte signature record.
use super::*;
pub use crate::abci_hash::signature_tracker::Signature;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Digest(pub [u8; 32]);

fn word(c: &mut Cursor<'_>, fixed: bool) -> Result<[u8; 32], GuardError> {
    let digits = text(c)?
        .strip_prefix("0x")
        .ok_or(GuardError::HexLength)?
        .as_bytes();
    if digits.is_empty()
        || digits.len() > 64
        || (fixed && digits.len() != 64)
        || (!fixed && digits.len() > 1 && digits[0] == b'0')
    {
        return Err(GuardError::HexLength);
    }
    let mut out = [0; 32];
    for (i, &d) in digits.iter().enumerate() {
        let nibble = match d {
            b'0'..=b'9' => d - b'0',
            b'a'..=b'f' => d - b'a' + 10,
            _ => return Err(GuardError::HexChar(char::from(d), i)),
        };
        let offset = digits.len() - 1 - i;
        out[offset / 2] |= nibble << (4 * (offset % 2));
    }
    if fixed {
        out.reverse();
    }
    Ok(out)
}

fn emit_word(w: &mut Writer<'_>, mut word: [u8; 32], fixed: bool) -> wire::Result {
    if !fixed {
        word.reverse();
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = String::with_capacity(66);
    buf.push_str("0x");
    for b in word {
        for digit in [b >> 4, b & 15] {
            if fixed || digit != 0 || buf.len() > 2 {
                buf.push(char::from(HEX[usize::from(digit)]));
            }
        }
    }
    if buf.len() == 2 {
        buf.push('0');
    }
    w.text(&buf)
}

impl Value for Digest {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        word(c, true).map(Self)
    }
}

impl Encode for Digest {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        emit_word(w, self.0, true)
    }
}

struct Scalar([u8; 32]);

impl Value for Scalar {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        word(c, false).map(Self)
    }
}

impl Encode for Scalar {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        emit_word(w, self.0, false)
    }
}

impl Value for Signature {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        let mut fields = Keys::start(c)?;
        let r = fields
            .take::<Scalar>(c, "r")?
            .ok_or(GuardError::MissingField("r"))?
            .0;
        let s = fields
            .take::<Scalar>(c, "s")?
            .ok_or(GuardError::MissingField("s"))?
            .0;
        let v = fields
            .take::<Byte>(c, "v")?
            .ok_or(GuardError::MissingField("v"))?
            .0;
        if fields.left != 0 {
            return Err(GuardError::UnknownVariant);
        }
        Ok(Self { r, s, v })
    }
}

impl Encode for Signature {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        w.record([
            ("r", &Scalar(self.r)),
            ("s", &Scalar(self.s)),
            ("v", &Byte(self.v)),
        ])
    }
}

named_record!(HashSignatureTracker {
    tracker: HeightVotes = "tracker",
    qrs: Vec<(u64, QuorumRecord)> = "qrs",
    highest_quorum_height: u64 = "highest_quorum_height",
    htm: BTreeMap<u64, HeightTime> = "htm",
    adu: Seconds = "adu",
    h: Hardfork = "h",
});

named_record!(HeightVotes {
    name: String = "name",
    hsc: Policy = "hsc",
    i: BTreeMap<u64, HeightState> = "i",
});

named_record!(HeightState {
    qst: Quorum<Digest> = "qst",
    vts: BTreeMap<Digest, SignatureSet> = "vts",
});

named_record!(SignatureSet {
    vks: BTreeMap<Digest, Signature> = "vks",
    hvs: UserMap<Signature> = "hvs",
});

named_record!(QuorumRecord {
    h: Digest = "h",
    a: UserMap<Signature> = "a",
    b: UserMap<Signature> = "b",
});

named_record! { HeightTime { t: DateTime = "t", } }

named_record!(Hardfork {
    q: bool = "q",
    l: Option<Digest> = "l",
});
