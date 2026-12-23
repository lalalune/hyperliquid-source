// The greeting holds a box. The two scalar fields follow each block in memory.
#[repr(C)]
pub struct Part {
    pub data: [u8; 2048],
    pub first: usize,
    pub second: usize,
}
impl Encode for Part {
    #[inline(always)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        self.first.encode(e)?;
        self.second.encode(e)?;
        e.writer().write(&self.data)
    }
}

#[repr(transparent)]
pub struct ThreeChunks(pub [Part; 3]);
impl Encode for ThreeChunks {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        self.0[0].encode(e)?;
        self.0[1].encode(e)?;
        self.0[2].encode(e)?;
        Ok(())
    }
}
