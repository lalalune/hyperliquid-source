// RE-008, node #115. Certificate rows use owned 72-byte signatures.
// Each call prepares a separate pair of limb arrays and borrows the
// recovery byte. The field offsets are observed independently of the
// declaration order used by the comparison build.
#[repr(C)]
pub struct Signature {
    pub r: [u64; 4],
    pub s: [u64; 4],
    pub recovery: u8,
}
pub struct Words<'a> {
    pub s: [u64; 4],
    pub r: [u64; 4],
    pub recovery: &'a u8,
}
type Signed = ([u8; 20], Signature);
type Timed = ([u8; 20], (u64, Signature));
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(offset_of!(Words, r) == 0);
    assert!(offset_of!(Words, s) == 32);
    assert!(offset_of!(Words, recovery) == 64);
    assert!(size_of::<Words>() == 72);
    assert!(size_of::<Signature>() == 72);
    assert!(size_of::<Signed>() == 96);
    assert!(offset_of!(Signed, 1) == 24);
    assert!(size_of::<Timed>() == 104);
    assert!(offset_of!(Timed, 1.0) == 24);
    assert!(offset_of!(Timed, 1.1) == 32);
};

impl Encode for Words<'_> {
    #[inline(never)]
    fn encode<E: Encoder>(&self, enc: &mut E) -> Result<(), EncodeError> {
        self.r[0].encode(enc)?;
        self.r[1].encode(enc)?;
        self.r[2].encode(enc)?;
        self.r[3].encode(enc)?;
        self.s[0].encode(enc)?;
        self.s[1].encode(enc)?;
        self.s[2].encode(enc)?;
        self.s[3].encode(enc)?;
        self.recovery.encode(enc)?;
        Ok(())
    }
}
impl Encode for Signature {
    #[inline(always)]
    fn encode<E: Encoder>(&self, enc: &mut E) -> Result<(), EncodeError> {
        Words {
            r: self.r,
            s: self.s,
            recovery: &self.recovery,
        }
        .encode(enc)?;
        Ok(())
    }
}

impl Encode for VecDeque<Signed> {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
        let len = self.len();
        e.writer().write_u64(len as u64)?;
        for pair in self {
            pair.encode(e)?;
        }
        Ok(())
    }
}
impl Encode for VecDeque<Timed> {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
        let len = self.len();
        e.writer().write_u64(len as u64)?;
        for pair in self {
            pair.encode(e)?;
        }
        Ok(())
    }
}
pub fn qc_buffer(d: &VecDeque<Signed>, e: &mut EncVec) -> Result<(), EncodeError> {
    d.encode(e)
}
pub fn qc_count(d: &VecDeque<Signed>, e: &mut EncSize) -> Result<(), EncodeError> {
    d.encode(e)
}
pub fn qc_borrow(d: &VecDeque<Signed>, e: &mut RefCount) -> Result<(), EncodeError> {
    d.encode(e)
}
pub fn tc_buffer(d: &VecDeque<Timed>, e: &mut EncVec) -> Result<(), EncodeError> {
    d.encode(e)
}
pub fn tc_count(d: &VecDeque<Timed>, e: &mut EncSize) -> Result<(), EncodeError> {
    d.encode(e)
}
pub fn tc_borrow(d: &VecDeque<Timed>, e: &mut RefCount) -> Result<(), EncodeError> {
    d.encode(e)
}
