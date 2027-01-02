"""Build the six matched source packets with their functions at the source positions #115 records.

A panic location holds file, line and column. The packets keep several #115 files in one lib.rs, so their locations
differ from #115. MOVES cuts whole items out of lib.rs, unchanged but for white space and comments, into files that
lib.rs includes: `include!` keeps the module, the symbol names and the code, and changes only the recorded position.
Each anchor is (line, column in the packet) -> (line, column in #115). Nothing built is run.
"""
import os
from pathlib import Path
import re
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
WI, ROOT = HERE.parent, HERE.parents[2]
PREFIX, TRIPLE = 'RE-006-i3911-transport-dec24-', 'x86_64-unknown-linux-gnu'
SAVE = '-Csave-temps -Clinker=true -Awarnings'
RUSTC = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes', '-L', 'out', '--out-dir', 'out']
LIB = RUSTC + ['--crate-type=rlib', '-Clinker-plugin-lto', '-Ccodegen-units=16']
CARGO = ['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--target', TRIPLE]
FRAME = {
    ('lu/lib.rs', 7, 19): ('base/src/lu.rs', {(8, 102): (16, 16), (12, 113): (33, 16), (14, 18): (35, 15)}),
    ('wire/lib.rs', 114, 125): ('net_utils/src/tcp/tcp_stream.rs', {(119, 62): (50, 73)}),
    ('wire/lib.rs', 135, 187): ('net_utils/src/tcp/read.rs', {(136, 78): (24, 77), (147, 13): (35, 13), (171, 53): (51, 47)}),
}
MOVES = {
    'frame-poll': FRAME,
    'tcp-client-polls': {
        ('lu/lib.rs', 8, 25): ('base/src/lu.rs', {(9, 102): (16, 16), (13, 101): (24, 16), (18, 113): (33, 16), (20, 18): (35, 15)}),
        # #115 has one function here; the packet needs a second spelling of it, at the same position.
        ('lu/lib.rs', 26, 37): ('bound/base/src/lu.rs', {(28, 123): (33, 16), (31, 21): (35, 15)}),
        ('wire/lib.rs', 61, 103): ('net_utils/src/tcp/write.rs', {(73, 69): (25, 98)}),
        ('wire/lib.rs', 107, 144): ('net_utils/src/tcp/tcp_client.rs',
                                    {(109, 65): (25, 70), (115, 79): (45, 84), (127, 92): (50, 115), (136, 13): (55, 13)}),
    },
    'forward-loop': {('caller/lib.rs', 32, 41): ('net_utils/src/channel.rs', {(35, 29): (117, 30)})},
}
PACKETS = ('listener-frame-poll', 'frame-poll', 'tcp-client-polls', 'forward-loop', 'metered-sends', 'rw-action-factory')


def flat(text):
    """The text on one line, without comments."""
    return re.sub(r'\s*\n\s*', ' ', re.sub(r'^\s*//.*$', '', text, flags=re.M))


def moved(lines, first, last, anchors):
    """Lines first..last with the character at each anchor on its new line and column."""
    text, starts, at = ''.join(lines[first - 1:last]), [0], 0
    for line in lines[first - 1:last]:
        starts.append(starts[-1] + len(line))
    out, now = '', 1
    for (line, column), (to, place) in sorted(anchors.items(), key=lambda item: item[1]):
        here = starts[line - first] + column - 1
        if here < at or to <= now:
            raise ValueError(f'anchor {line}:{column} out of order')
        out += flat(text[at:here]) + '\n' * (to - now) + ' ' * (place - 1)
        at, now = here, to
    return out + flat(text[at:]) + '\n'


def lay_out(source, moves):
    """Apply MOVES to a copy of a packet's source tree."""
    for name in sorted({name for name, _, _ in moves}):
        path = source / name
        lines = path.read_text().splitlines(keepends=True)
        new = list(lines)
        for (which, first, last), (target, anchors) in moves.items():
            if which == name:
                out = path.parent / target
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_text(moved(lines, first, last, anchors))
                new[first - 1:last] = [f'include!("{target}");\n'] + [''] * (last - first)
        path.write_text(''.join(new))


def build(name, folder, moves=None):
    """One clean build in the empty folder; returns the paths of its probe objects."""
    folder = Path(folder)
    shutil.copytree(WI / (PREFIX + name) / 'source', folder / (PREFIX + name) / 'source')
    if name == 'listener-frame-poll':  # its manifest names the reader crates of the first packet
        shutil.copytree(WI / (PREFIX + 'frame-poll') / 'source', folder / (PREFIX + 'frame-poll') / 'source')
    source = folder / (PREFIX + name) / 'source'
    for path in sorted(folder.rglob('Cargo.toml')):  # vendored crates and other packets by absolute path
        def absolute(match):
            real = Path(os.path.normpath(WI / path.parent.relative_to(folder) / match[1]))
            if any(real.is_relative_to(WI / p.name) for p in sorted(folder.iterdir())):
                real = folder / real.relative_to(WI)
            return f'"{real}"'
        path.write_text(re.sub(r'"((?:\.\./)+[^"]*)"', absolute, path.read_text()))
    for path in sorted(folder.rglob('Cargo.lock')):
        if 'registry+' in path.read_text():
            raise ValueError(f'{name}: registry source in Cargo.lock')
    for which in (name, 'frame-poll') if name == 'listener-frame-poll' else (name,):
        lay_out(folder / (PREFIX + which) / 'source', (MOVES if moves is None else moves).get(which, {}))
    home, out = folder / 'cargo-home', folder / 'target'
    home.mkdir()
    env = {k: v for k, v in os.environ.items() if not k.startswith('CARGO') and k not in ('RUSTFLAGS', 'RUSTC_WRAPPER')}
    env |= dict(CARGO_HOME=str(home), CARGO_TARGET_DIR=str(out), CARGO_INCREMENTAL='0',
                CARGO_BUILD_JOBS=os.environ.get('PLACEMENT_JOBS', '2'))
    objects, prefix = out / TRIPLE / 'release/deps', 'probe-'
    if name == 'rw-action-factory':
        (source / 'out').mkdir()
        objects, prefix = source / 'out', 'main.'
        commands = [LIB + ['base.rs'], LIB + ['observer.rs'],
                    LIB + ['--extern', 'base=out/libbase.rlib', '--extern', 'observer=out/libobserver.rlib', 'locks.rs'],
                    RUSTC + ['-Clto=thin', '-Csave-temps', '-Clinker=true', '--extern', 'locks=out/liblocks.rlib', 'main.rs']]
    elif name == 'metered-sends':
        objects = out / 'release/deps'
        (folder / 'libjemalloc.a').write_bytes(b'!<arch>\n')  # nothing is linked: skip the C build
        env['JEMALLOC_OVERRIDE'] = str(folder / 'libjemalloc.a')
        commands = [['cargo', '+1.95.0', 'rustc', '--offline', '--locked', '--release', '--bin', 'probe', '--',
                     '-Csave-temps', '-Clinker=true', '-Cllvm-args=-inline-threshold=275']]
    else:
        env['RUSTFLAGS'], commands = SAVE, [CARGO]
    for command in commands:
        done = subprocess.run(command, cwd=source, env=env, capture_output=True, text=True)
        if done.returncode:
            raise ValueError(f'{name}: {command[0]} failed\n{done.stderr[-3000:]}')
    return [p for p in sorted(objects.glob('*.o')) if p.name.startswith(prefix) and 'no-opt' not in p.name]
