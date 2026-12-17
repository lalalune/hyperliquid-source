#[derive(Clone, Copy)]
pub struct Location {
    pub file: &'static str,
    pub line: u32,
}
impl std::fmt::Display for Location {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self { file, line } = self;
        write!(f, "{file}:{line}")
    }
}
impl Location {
    #[inline(never)]
    pub fn key(&self) -> String {
        self.to_string().replace('/', ":")
    }
}
