"""RE-001 #3914. Compare three MessagePack specializations with a pretty JSON writer."""
import os
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent/'RE-008-node115-abci-context-rmp/harness'


def adapt(path, changes, suffix=''):
    s = path.read_text()
    for old, new in changes:
        if old not in s:
            raise ValueError(old)
    out, i = [], 0
    while i < len(s):
        for old, new in changes:
            if s.startswith(old, i):
                out.append(new); i += len(old); break
        else:
            out.append(s[i]); i += 1
    path.write_text(''.join(out)+suffix)


def stage(dest, tag):
    shutil.copytree(BASE, dest, ignore=shutil.ignore_patterns('target'))
    if tag == 'plain':
        return
    # Inline Hardfork as in RE-009-i3923-abci-checkpoint-context. Keep Mac
    # separate from the next-id fields, with multiple serialization sites.
    fields = [('pub round: u64', 'pub round: Round'), ('Option<u64>', 'Option<usize>'),
              ('pub hardfork: Hardfork,\n    pub n:', 'pub other: u64,\n    pub n:'),
              ('time: NaiveDateTime,', 'time: Time,')]
    args = [('version: 2, round: 3', 'version: 2, round: Round(3)'),
            ('hardfork: Hardfork { version: 1, round: 2 },', 'other: 12,'), ('time: t,', 'time: Time(t),')]
    for name, num in zip(('mac', *'abcde'), (11, *range(4, 9)), strict=True):
        fields.append((f'pub {name}: u64,', f'pub {name}: Mac,'))
        args.append((f' {name}: {num},', f' {name}: Mac({num}),'))
    if tag == 'named':
        time = (HERE/'checkpoint_time.rs').read_text()
        args.append(('let h = black_box(', 'let _ = black_box(named::w(&Dynamic(black_box("Time"),t)));\n'
                                           '    let h = black_box('))
    else:
        time = '#[derive(Serialize)] pub struct Time(pub NaiveDateTime);\n'
    adapt(dest/'ctx/src/lib.rs', fields, '\n'+time+'\n#[derive(Serialize)] pub struct Mac(pub u64);\n')
    adapt(dest/'app/src/main.rs', args)


def build(folder):
    triple = 'x86_64-unknown-linux-gnu'
    flags = ['-Clinker='+str(HERE.parent/'RE-001-node115-five-record-names/keep.sh'),
             '--cap-lints', 'allow', '--remap-path-prefix='+str(Path.home())+'=~']
    registry = Path(os.environ.get('CARGO_HOME', Path.home()/'.cargo'))/'registry/src'
    for lib in ('serde_core-1.0.228', 'rmp-serde-1.3.0'):
        src, = registry.glob('index.crates.io-*/'+lib)
        flags.append(f"--remap-path-prefix={src}=/home/ubuntu/hl/code_Mainnet/z_vendor/{lib.rsplit('-', 1)[0]}")
    for tag in ('plain', 'inline', 'named'):
        dest = folder/tag
        stage(dest, tag)
        keep = folder/(tag+'.objects')
        keep.mkdir()
        env = dict(os.environ, KEEP=str(keep), CARGO_ENCODED_RUSTFLAGS='\x1f'.join(flags),
                   CARGO_TARGET_DIR=str(folder/(tag+'-target')), CARGO_INCREMENTAL='0')
        subprocess.run(['cargo', '+1.95.0', '--config', f'target.{triple}.jemalloc.rustc-cfg=["prefixed"]',
                        'build', '--target', triple, '--release', '--locked', '--offline', '-j3'],
                       env=env, cwd=dest, check=True)
    subprocess.run(['bash', str(HERE/'context_build.sh'), str(folder), 'exchange'], cwd=ROOT, check=True)


if __name__ == '__main__':
    build(Path(sys.argv[1]).resolve())
