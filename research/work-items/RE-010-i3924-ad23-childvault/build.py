"""Compile the three RE-010 #3924 slot 13 objects. No captured input is linked."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import require
import unwind_compare_115 as frames

REV = '59807616e1fa2540724bfbac14d7976d7e4a3860'
HOST = 'x86_64-unknown-linux-gnu'
RUSTC = ['rustc', '+1.95.0']
FILES = ['resolver.rs', 'allocator.rs', 'probe.rs', 'cases.rs', 'l1/src/dex_registry/clearinghouses.rs']
COMMON = ['--edition=2021', '--target', HOST, '-Copt-level=3', '-Coverflow-checks=yes']
PROFILE = ['--crate-type=bin', '--crate-name=probe', '--emit=obj', '-Ccodegen-units=16',
           '-Clto=thin', '-Cllvm-args=-phi-node-folding-threshold=0']


def frame_values(row):
    return {k: (v.hex() if isinstance(v, bytes) else list(v) if isinstance(v, tuple) else v)
            for k, v in row.items() if k in frames.FIELDS}


def symbol(objects, obj, index):
    """Cross a codegen unit boundary only via a unique definition of the same symbol."""
    _, _, section, at, size = obj.syms[index]
    if section == 0:
        name = obj.symbol(index)
        (obj, section, at, size), = [
            (unit, s, off, n) for unit in objects for sym, _, s, off, n in unit.syms
            if s and unit.text(sym) == name]
    require(0 < section < len(obj.sh), 'not a defined section')
    return obj, section, at, size


def leaf(objects, obj, index):
    """Extract the complete referenced data item and each nested absolute relocation."""
    unit, sec, at, size = symbol(objects, obj, index)
    data = unit.section(sec)
    require(at == 0 and size in (0, len(data)), 'data extent')
    fields = {}
    for off, (kind, ref, addend) in unit.relocations(sec).items():
        require(kind == 1 and addend == 0, 'expected R_X86_64_64')
        dep, part, base, _ = symbol(objects, unit, ref)
        name = unit.symbol(ref)
        if len(data) == 24:
            length = int.from_bytes(data[8:16], 'little')
            path = dep.section(part)[base:base + length]
            require(len(path) == length, 'truncated Location path')
            name = path.decode()
        fields[str(off)] = name
    return dict(data_hex=data.hex(), fields=fields)


def extract(objects, negative):
    (obj, sym, sec, at, size), = [
        (unit, names[0], s, a, n) for unit in objects for names, s, a, n in unit.functions()
        if names[0].startswith('_ZN5probe6handle17h')]
    body = obj.section(sec)
    require(at == 0 and size == len(body), 'whole handler STT_FUNC')
    fields, leaves, helper_sizes = [], {}, {}
    for off, (kind, ref, addend) in sorted(obj.relocations(sec).items()):
        require(obj.syms[ref][3] == 0, 'handler relocation symbol origin')
        name = obj.symbol(ref)
        fields.append(dict(offset=off, width=4, kind=kind, symbol=name, addend=addend))
        if not negative and kind == 2:
            leaves[hex(off)] = leaf(objects, obj, ref)
        if not negative and kind == 4 and name != '_Unwind_Resume':
            dep, part, start, _ = symbol(objects, obj, ref)
            n, = [n for _, s, a, n in dep.functions() if (s, a) == (part, start)]
            helper_sizes[hex(off)] = n
    row = dict(source_hex=body.hex(), relocations=fields)
    if not negative:
        row.update(symbol=sym, compiled_frame=frame_values(obj.frame(sec, at)),
                   referenced_data=leaves, compiled_callee_sizes=helper_sizes)
    return row


def compile_copy(folder, compiler, copy, negative=False):
    out = folder / (copy + ('-control' if negative else ''))
    out.mkdir()
    control = ['--cfg', 'plain_iter'] if negative else []
    subprocess.run([*compiler, *PROFILE, '--cfg', copy, *control, '--extern', 'resolver=libresolver.rlib',
                    '--out-dir', out, 'probe.rs'], cwd=folder, check=True)
    objects = [frames.Object(f.read_bytes()) for f in sorted(out.glob('probe.*.o'))]
    return extract(objects, negative)


def build(compiler, copies, tests):
    scratch = ROOT / 'work/childvault'
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch) as directory:
        folder = Path(directory)
        for f in FILES:
            (folder / f).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(HERE / f, folder / f)
        subprocess.run([*compiler, '--crate-type=rlib', 'resolver.rs'], cwd=folder, check=True)
        rows = []
        for copy in copies:
            row = compile_copy(folder, compiler, copy)
            row['copy'] = copy
            if copy == 'central':
                row['plain_iterator'] = compile_copy(folder, compiler, copy, negative=True)
            rows.append(row)
        if tests:
            subprocess.run([*compiler, '--crate-type=rlib', '--cfg', 'fixture', '-o',
                            'libsample.rlib', 'resolver.rs'], cwd=folder, check=True)
            for copy in copies:
                print('Rust fixtures for', copy, flush=True)
                subprocess.run([*compiler, '--cfg', copy, '--test', '--extern', 'resolver=libsample.rlib',
                                '-o', 'cases', 'probe.rs'], cwd=folder, check=True)
                subprocess.run([folder / 'cases', '--test-threads=1'], cwd=folder, check=True)
        return rows


def rebuild(copies):
    info = subprocess.check_output([*RUSTC, '-Vv'], text=True)
    require('commit-hash: ' + REV in info and 'host: ' + HOST in info, 'expected Linux rustc 1.95.0')
    print(info.strip(), flush=True)
    sysroot = subprocess.check_output([*RUSTC, '--print', 'sysroot'], text=True).strip()
    remap = f'--remap-path-prefix={sysroot}/lib/rustlib/src/rust=/rustc/{REV}'
    compiler = [*RUSTC, *COMMON, remap]
    rows = build(compiler, copies, True)
    require(rows == build(compiler, copies, False), 'clean builds differ')
    print('Two clean builds agree on all bodies, fields, data, frames and central control.', flush=True)
    return rows
