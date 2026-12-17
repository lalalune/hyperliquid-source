#[unsafe(no_mangle)]
#[inline(never)]
pub fn lookup<'a>(m: &'a clap::ArgMatches<'_>, name: &str) -> Option<&'a str> {
    m.value_of(name)
}

#[unsafe(no_mangle)]
pub fn present(m: &clap::ArgMatches<'_>, name: &str) -> bool {
    m.is_present(name)
}

#[unsafe(no_mangle)]
pub fn count(m: &clap::ArgMatches<'_>, name: &str) -> u64 {
    m.occurrences_of(name)
}
