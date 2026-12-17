/// Projection of the 0x120-byte item selected by the local index.
#[repr(C)]
pub struct Book {
    pub prefix: [u8; 0xa8],
    pub inner: [u8; 0x78],
}

pub struct Books(pub Vec<Book>);

impl Books {
    // The target preserves the index and length in the panic path.
    #[inline(always)]
    pub fn read(&self, local: usize) -> &Book {
        &self.0[local]
    }

    #[inline(always)]
    pub fn write(&mut self, offset: usize) -> &mut Book {
        self.0.as_mut_slice().get_mut(offset).unwrap()
    }
}
