// Compiled beside the pinned baseline to reuse its encoder ABI and varint stub.
#[repr(C)]
pub struct SignatureView<'a> {
    pub r: [u64; 4],
    pub s: [u64; 4],
    pub recovery: &'a u8,
}

impl Encode for SignatureView<'_> {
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
pub fn write_signature(p: &SignatureView<'_>, e: &mut EncVec) -> Result<(), EncodeError> {
    p.encode(e)
}

#[repr(C)]
pub struct SignedPair(pub i64, pub u64);
impl Encode for SignedPair {
    #[inline(always)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
        let n = if self.0 < 0 {
            !(self.0 as u64) * 2 + 1
        } else {
            (self.0 as u64) * 2
        };
        n.encode(e)?;
        self.1.encode(e)?;
        Ok(())
    }
}
#[repr(C)]
pub struct Peer {
    pub value: u64,
    pub first: Addr20,
    pub second: Addr20,
    pub code: u32,
}
impl Encode for Peer {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
        self.first.encode(e)?;
        self.second.encode(e)?;
        e.enc_variant_u32(&self.code)?;
        self.value.encode(e)?;
        Ok(())
    }
}
pub fn write_peer(p: &Peer, e: &mut EncVec) -> Result<(), EncodeError> {
    p.encode(e)
}

#[repr(C)]
pub struct Status {
    pub snapshot: Option<HorizonState>,
    pub w: u64,
    pub pair: SignedPair,
    pub a: Addr20,
    pub k: u32,
}
impl Encode for Status {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
        self.a.encode(e)?;
        self.w.encode(e)?;
        e.enc_variant_u32(&self.k)?;
        self.pair.encode(e)?;
        self.snapshot.encode(e)?;
        Ok(())
    }
}
pub fn write_status(p: &Status, e: &mut EncVec) -> Result<(), EncodeError> {
    p.encode(e)
}

impl Encode for VecDeque<([u8; 20], u64)> {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
        let len = self.len();
        e.writer().write_u64(len as u64)?;
        for (a, n) in self {
            e.writer().write(a)?;
            n.encode(e)?;
        }
        Ok(())
    }
}
pub fn write_ring(p: &VecDeque<([u8; 20], u64)>, e: &mut EncVec) -> Result<(), EncodeError> {
    p.encode(e)
}

impl Encode for BTreeMap<[u8; 20], u64> {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
        let len = self.len();
        e.writer().write_u64(len as u64)?;
        for (a, n) in self {
            e.enc_addr20(a)?;
            n.encode(e)?;
        }
        Ok(())
    }
}
pub fn write_tree(p: &BTreeMap<[u8; 20], u64>, e: &mut EncVec) -> Result<(), EncodeError> {
    p.encode(e)
}
impl Encode for std::collections::BTreeSet<[u8; 20]> {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
        let len = self.len();
        e.writer().write_u64(len as u64)?;
        for a in self {
            e.enc_addr20(a)?;
        }
        Ok(())
    }
}
pub fn write_set(
    p: &std::collections::BTreeSet<[u8; 20]>,
    e: &mut EncVec,
) -> Result<(), EncodeError> {
    p.encode(e)
}

#[inline(always)]
fn count_inner<E: Encoder>(s: &HorizonInner, e: &mut E) -> Result<(), EncodeError> {
    s.opt_mt.encode(e)?;
    enc_opt_tail_inline(&s.opt_tail, e)?;
    Ok(())
}
#[inline(never)]
pub fn count_snapshot<E: Encoder>(s: &HorizonState, e: &mut E) -> Result<(), EncodeError> {
    count_inner(&s.inner, e)?;
    s.map.encode(e)?;
    Ok(())
}

pub trait CountEncoder: Encoder {
    fn count_item(&mut self, s: &HorizonState) -> Result<(), EncodeError>;
}
impl CountEncoder for EncSize {
    #[inline(always)]
    fn count_item(&mut self, s: &HorizonState) -> Result<(), EncodeError> {
        count_snapshot(s, self)?;
        Ok(())
    }
}
impl Status {
    #[inline(never)]
    pub fn count_status<E: CountEncoder>(&self, e: &mut E) -> Result<(), EncodeError> {
        self.a.encode(e)?;
        self.w.encode(e)?;
        e.enc_variant_u32(&self.k)?;
        self.pair.encode(e)?;
        if let Some(s) = &self.snapshot {
            e.writer().write(&[1])?;
            e.count_item(s)?;
        } else {
            e.writer().write(&[0])?;
        }
        Ok(())
    }
}
pub fn count(p: &Status, e: &mut EncSize) -> Result<(), EncodeError> {
    p.count_status(e)
}
