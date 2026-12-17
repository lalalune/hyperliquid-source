// Reuse the root-node probe's Sink layout and allocator. The BLAKE3
// implementation is outside this comparison. Keep its Rust call boundary.
unsafe extern "Rust" {
    fn update<'a>(sink: &'a mut Sink, bytes: &[u8]) -> &'a mut Sink;
}

impl Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        // Object-code probe only. The external update is deliberately unlinked.
        unsafe { update(self, bytes) };
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// Keep an addressable drop shim in the same codegen unit as the writer.
mod cleanup {
    #[inline(never)]
    pub fn error_drop<T>() -> unsafe fn(*mut T) {
        std::ptr::drop_in_place::<T>
    }
}
