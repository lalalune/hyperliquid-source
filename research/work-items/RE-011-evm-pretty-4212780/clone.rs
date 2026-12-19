impl Clone for Reth115Block {
    #[inline]
    fn clone(&self) -> Self {
        Self(clone_block(&self.0))
    }
}

#[inline(never)]
fn clone_block<B: Clone>(block: &B) -> B {
    block.clone()
}
