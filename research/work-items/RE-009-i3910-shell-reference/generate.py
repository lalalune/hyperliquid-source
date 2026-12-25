"""Combine the shell, file, word and search projections in scratch. No captured inputs."""
from pathlib import Path
import shutil
import sys

wi = Path('research/work-items')
out, profile = Path(sys.argv[1]), sys.argv[2]
shutil.copytree(wi / 'RE-009-i3910-storage-dec24-shell-files/harness', out)
(out / 'base/word.rs').write_text('pub use generator::fresh_name as word;\n')


def substitute(data, before, after):
    if data.count(before) != 1:
        raise ValueError('projection drift: ' + before)
    return data.replace(before, after)


# Address uses retain the I/O error cleanup shared by the diagnostic closures.
glue = '''
#[inline(never)]
pub fn keep_glue() {
    std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
}
'''
if profile == 'inline-drop':
    glue = glue.replace('std::ptr::drop_in_place::<std::io::Error> as *const ()', '()')

# Keep the two literal contains calls in one unit with the split iterator.
source = (wi / 'RE-002-node115-str-contains-ranged/harness/src/main.rs').read_text()
patterns = source.split('pub mod m {')[1].split('\n}\n')[0]
if profile != 'collect':
    patterns = substitute(patterns, 's.split(p).collect()', '''let mut parts = Vec::new();
        for part in s.split(p) { parts.push(part); }
        parts''')

# Share the filtered shlex renderer with the wc -l argument set in RE-012.
shell = out / 'base/shell.rs'
src = shell.read_text().split('/// Further substring')[0]
src = substitute(src, 'shlex::try_join([$($a),*].iter().copied())', '$crate::shell::render(&[$($a),*])')
src += glue + patterns + '''
#[inline(always)]
pub fn render(args: &[&str]) -> Result<String, shlex::QuoteError> {
    shlex::try_join(args.iter().copied().filter(|s| !s.trim().is_empty()))
}
#[inline(never)]
pub fn line_count(path: &str) -> Result<String, shlex::QuoteError> {
    render(&["wc", "-l", path])
}
impl Shell {
    #[track_caller]
    pub fn run_ref(&self) -> Result<()> { self.wait_inner() }

    #[inline]
    pub fn from_words(words: &[&str], output: Output) -> Result<Self> {
        let cmd = render(words)?;
        Ok(Self { cmd, output })
    }
}
'''
shell.write_text(src)

fu = out / 'base/fu.rs'
src = substitute(fu.read_text(), '''    let mut s = sh!("mv", src, dst);
    s.output = Output::Discard;
    s.run()''', '''    let args = ["mv", src, dst];
    crate::shell::Shell::from_words(&args, Output::Discard)?.run_ref()''')
fu.write_text(src + glue)

# These pointers affect std's code generation. No lookup or subprocess takes place.
uses = '''base::shell::keep_glue();
    b(base::shell::line_count as *const ());
    b(std::process::Command::output as *const ());
    b(<str as std::net::ToSocketAddrs>::to_socket_addrs as *const ());
    b(std::process::Command::status as *const ());
    b(std::process::Child::try_wait as *const ());
    b(std::fs::File::create::<&str> as *const ());
    b(std::fs::OpenOptions::open::<&str> as *const ());
    b(std::fs::read::<&str> as *const ());
    b(std::fs::read_to_string::<&str> as *const ());
    base::fu::keep_glue();
    b(base::shell::restart_style(&p));
    b(base::shell::redirected(&p));
    b(base::shell::split(&p,b(" ")));'''
if profile == 'no-lookup':
    uses = substitute(uses, '    b(<str as std::net::ToSocketAddrs>::to_socket_addrs as *const ());\n', '')
main = out / 'main.rs'
main.write_text(substitute(main.read_text(), 'b(base::shell::searches(b(&p), &p));', uses))
