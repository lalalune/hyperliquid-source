// The two map callbacks receive only the round and owned signature.
// The 20-byte signer and map length are handled by their callers.
#[inline(never)]
pub fn round_count(p: &(u64, Signature), e: &mut EncSize) -> Result<(), EncodeError> {
    p.encode(e)
}

#[inline(never)]
pub fn round_ref(p: &(u64, Signature), e: &mut RefCount) -> Result<(), EncodeError> {
    p.encode(e)
}
