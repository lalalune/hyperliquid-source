"""Build the two connected #115 position entry paths in the netting graph."""
from pathlib import Path
import os
import subprocess
import sys

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd().resolve())
NETTING = HERE.parent / 'RE-007-risk-netting-115'
sys.path.insert(0, str(NETTING))
from create import create, once
from replay import RUSTC, CARGO, elf, need, frame, uw, normalized, read_data
from size import location
from compare import instructions

OVERFLOW = Path('src/node115-overflow-event/Cargo.toml')
NUM = HERE.parent / 'RE-004-i3908-qtys-finite-clamp-scale/harness/hl_num.rs'
FLAGS = ['--crate-type=lib', '--emit=obj', '-Cllvm-args=-enable-gvn-hoist',
         '-Cllvm-args=-gvn-hoist-max-depth=4']
WRITER, UPDATE = 0x4487910, 0x4203320
FUNC = {WRITER: '6writer17h', UPDATE: '11fill_update17h'}


def assemble(out):
    src = create(out)
    text = once(src.read_text(encoding="utf-8"), 'pub struct Book {', '#[derive(Default)]\npub struct Book {')
    text = once(text, 'tail: [u64; 4],', 'tail: L1Map<usize, u64>,')
    text = once(text, '#[cfg(not(replay))]', (HERE / 'entry.rs').read_text(encoding="utf-8") + '\n#[cfg(not(replay))]')
    (out / 'hl_num.rs').write_bytes(NUM.read_bytes())
    src.write_text(text, encoding="utf-8")
    return src


def deps(cache):
    cargo = CARGO.copy()
    cargo[cargo.index('-j') + 1] = '1'
    flags = []
    for directory, cmd, libs in [
        ('lev', cargo, ('indexmap', 'leverage_update_sink')),
        ('overflow', cargo[:cargo.index('--manifest-path')] + ['--manifest-path', str(OVERFLOW)],
         ('node115_overflow_event',)),
    ]:
        print(*cmd, '--target-dir <cache>/' + directory, flush=True)
        path = cache / directory
        subprocess.run(cmd + ['--target-dir', str(path)], check=True)
        dep = path / 'release/deps'
        flags += ['-L', 'dependency=' + str(dep)]
        for lib in libs:
            rlib, = dep.glob('lib' + lib + '-*.rlib')
            flags += ['--extern', lib + '=' + str(rlib)]
    return flags


def build(src, flags, root, units):
    root.mkdir()
    cmd = RUSTC + [str(src), *flags, *FLAGS, '-Ccodegen-units=' + str(units),
                   '--remap-path-prefix', f'{src.parent}=entry', '--out-dir', str(root)]
    subprocess.run(cmd, check=True, env=dict(os.environ, RISK_ALLOCATOR=str(src.parent / 'allocator.rs')))
    functions = {}
    for path in sorted(root.glob('*.o')):
        for sym, (body, fields) in elf.functions(path.read_bytes()).items():
            if any(key in sym for key in FUNC.values()):
                need(sym not in functions, 'duplicate entry function')
            functions.setdefault(sym, (body, fields, path))
    return functions


def function(funcs, va):
    symbol, = [s for s in funcs if FUNC[va] in s]
    return symbol, *funcs[symbol]
