include!("tags.rs");
impl std::fmt::Display for Error {
    #[inline(never)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(&std::mem::discriminant(self), f)
    }
}
