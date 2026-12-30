"""Offline builds for the RE-005 #3907 header comparison. All outputs stay in scratch."""
from pathlib import Path
import hashlib
import os
import subprocess as sp

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
W = ROOT / "work/i3907-step2-a"
PREV = HERE.parent / "RE-005-i3907-serialization-size-encoders-wave1"
OLD = HERE.parent / "RE-005-node115-serialization-encode-to-vec/harness"
ROW = HERE.parent / "RE-005-node115-serialization-block-record-writers/harness"
PATH = 'z_forks/bincode-fork/src/enc/write.rs'
RUST = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes',
        '-Csymbol-mangling-version=v0', '-Cllvm-args=-threads=1']
LINK = '-Clink-arg=-Wl,--threads=1'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run(d, *args, flags=''):
    env = dict(os.environ, TMPDIR=str(d), CARGO_HOME=str(d/'offline'), CARGO_NET_OFFLINE='true',
               RUSTFLAGS=flags, CARGO_BUILD_JOBS='1', CARGO_TARGET_DIR=str(d/'target'))
    sp.run(args, cwd=d, env=env, check=True)


def old(d):
    d.mkdir()
    files = ['Cargo.toml', 'Cargo.lock', 'app/Cargo.toml', 'app/src/main.rs',
             'bincode_fork/Cargo.toml', 'bincode_fork/src/lib.rs']
    for name in files:
        (d/name).parent.mkdir(exist_ok=True, parents=True)
        (d/name).write_bytes((PREV/name).read_bytes())
    run(d, 'cargo', '+1.95.0', 'build', '--quiet', '--release', '--offline', '--locked',
        '--jobs', '1', flags='-C save-temps -Cllvm-args=-threads=1 ' + LINK)
    return {name: sha((d/name).read_bytes()) for name in files}


def fork():
    # Use the original two-pass wrapper and error layout, with the established
    # four-width length primitive instead of the wrapper probe's two widths.
    lib = (OLD/'lib.rs').read_text(encoding="utf-8")
    rows = (ROW/'lib.rs').read_text(encoding="utf-8")
    lib = (lib[:lib.index('#[inline(never)]\npub fn varint_u64')] +
           lib[lib.index('#[inline(never)]\npub fn encode_to_vec_ref'):
               lib.index('#[inline(never)]\npub fn encode_to_vec_val')] +
           lib[lib.index('impl Encode for u8'):])
    lib += '\npub type Res = Result<(), EncodeError>;\n'
    lib += rows[rows.index('macro_rules! varint'):rows.index('varint!(varint_u64')]
    lib += """
impl Encode for Vec<u8> {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        let n = self.len();
        varint_usize(e.writer(), n)?;
        e.writer().write(self.as_slice())?;
        Ok(())
    }
}
"""
    lib = lib.replace('pub trait Writer {', 'pub trait Writer {\n    const COUNT: bool = false;')
    lib = lib.replace('    pub writer: W,\n    pub config: C,', '    pub config: C,\n    pub writer: W,')
    lib = lib.replace('impl Writer for VecWriter {', 'impl Writer for VecWriter {\n    #[inline(always)]')
    lib = lib.replace('impl Writer for SizeWriter {', 'impl Writer for SizeWriter {\n    const COUNT: bool = true;')
    # Reproduce the source coordinate of the two checked additions.
    line = lib[:lib.index('        self.bytes_written +=')].count('\n') + 1
    return lib.replace('impl Writer for SizeWriter {', '\n' * (78-line) + 'impl Writer for SizeWriter {')


def joint(d, fixtures=False):
    d.mkdir()
    for src in [HERE/'app.rs', HERE/'fixtures.rs', OLD/'jem_shim.rs']:
        (d/src.name).write_bytes(src.read_bytes())
    (d/'size_model.rs').write_text(fork(), encoding="utf-8")
    for lib in ('jem_shim', 'size_model'):
        opts = ['--remap-path-prefix=size_model.rs=' + PATH] if lib == 'size_model' else []
        run(d, *RUST, '--crate-type=rlib', '-Cembed-bitcode=yes', *opts, lib+'.rs')
    model = ['--extern', 'size_model=libsize_model.rlib']
    run(d, *RUST, '--crate-name=app', '-Csave-temps', LINK, '-Clto=thin', '-Ccodegen-units=16',
        *model, '--extern', 'jem_shim=libjem_shim.rlib', 'app.rs')
    if fixtures:
        src = (d/'app.rs').read_text(encoding="utf-8")
        for name, source in [('probe', src), ('empty', src.replace('match &v.more {',
                  'match v.more.as_ref().filter(|(p,_)| !p.payload.words.is_empty()) {')),
                  ('skip', src.replace('for p in parts {', 'for p in parts.iter().skip(1) {'))]:
            (d/(name+'.rs')).write_text(source, encoding="utf-8")
            run(d, *RUST, LINK, '--cfg', 'fixtures', *model, name+'.rs')
    return {name: sha((d/name).read_bytes()) for name in ('app.rs','fixtures.rs','jem_shim.rs','size_model.rs')}
