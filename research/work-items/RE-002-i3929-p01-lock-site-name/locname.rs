
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CodeLocation {
    pub fln: &'static str,
    pub line: u32,
}

impl std::fmt::Display for CodeLocation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self { fln, line } = self;
        write!(f, "{fln}:{line}")
    }
}

/// Lock-site name: file:line with every slash turned into a colon.
pub fn lock_site_name(loc: CodeLocation) -> String {
    loc.to_string().replace('/', ":")
}
