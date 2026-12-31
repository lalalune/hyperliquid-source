#!/usr/bin/env python3
"""RE-007 #3916. Compare complete #115 FDEs with independent, unmodified rustc objects. MIT."""
import argparse
import importlib.util
import io
import json
import os
import re
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.dwarf.callframe import CallFrameInfo, FDE
from elftools.elf.elffile import ELFFile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT)
OLD = HERE.parent / 'RE-007-node115-risk-mark-collect'
UNWIND = HERE.parent / 'RE-007-i3916-risk-ownership-fold-unwind'
spec = importlib.util.spec_from_file_location('fold_unwind', UNWIND / 'check.py')
fold = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fold)
v = fold.v
VA = 0x24e5d00
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE = '7f21f18d2f99514a8d8d5c84635931ecb883bada'
RUST = 'rustc 1.95.0 (59807616e 2026-04-14)'
FLAGS = '-Csave-temps -Csymbol-mangling-version=v0 --remap-path-prefix=$ROOT=/src'
CARGO = ['cargo', '+1.95.0']
PROFILE = ['--release', '--locked', '--offline', '--manifest-path', str(REL / 'Cargo.toml')]
COMPILE = CARGO + ['rustc'] + PROFILE + ['--', '-Ccodegen-units=4']
TEST = CARGO + ['test'] + PROFILE + ['--', '--test-threads=1']
FIELDS = [
    # Offset, RELA kind, symbol fragment, original target VA (or GOT slot), RELATIVE destination.
    (0x159, 9, '5quote', 0x64e5f70, 0x44d9060),
    (0x1a5, 9, '8grow_one', 0x64e4d28, 0x59621c0),
    (0x220, 2, 'anon.', 0x6437528, None),
    (0x226, 9, '18panic_bounds_check', 0x64df620, 0x1680cbf),
    (0x22f, 2, 'anon.', 0x6431400, None),
    (0x235, 9, '18panic_bounds_check', 0x64df620, 0x1680cbf),
    (0x27b, 9, '_rjem_sdallocx', 0x64df4a0, 0x635de30),
    (0x283, 4, '_Unwind_Resume', 0x63f0a50, None),
]


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def run(command, dest):
    env = dict(os.environ, CARGO_BUILD_JOBS='1', CARGO_NET_OFFLINE='true',
               CARGO_TARGET_DIR=str(dest), RUSTFLAGS=FLAGS.replace('$ROOT', str(ROOT)),
               RAYON_NUM_THREADS='1', CARGO_INCREMENTAL='0')
    for key in ('CARGO_ENCODED_RUSTFLAGS', 'JEMALLOC_OVERRIDE'):
        env.pop(key, None)
    print('$', ' '.join(command), flush=True)
    proc = subprocess.run(command, cwd=ROOT, env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True)
    if proc.returncode:
        raise RuntimeError(proc.stdout.replace(str(ROOT), '$ROOT'))
    for line in proc.stdout.splitlines():
        if line.startswith(('warning:', 'test ', 'running ')):
            print(line.replace(str(ROOT), '$ROOT'))


def source_locations(elf, start):
    """Follow both linked PC32 operands to the Rust caller locations in the fixture."""
    def read(addr, size):
        offset, = elf.address_offsets(addr, size)
        elf.stream.seek(offset)
        return elf.stream.read(size)

    relative = {row['r_offset']: row['r_addend']
                for row in elf.get_section_by_name('.rela.dyn').iter_relocations()
                if row['r_info_type'] == 8 and row['r_info_sym'] == 0}
    for off, line, column in ((0x220, 21, 13), (0x22f, 25, 15)):
        src = start + off
        location = src + 4 + struct.unpack('<i', read(src, 4))[0]
        _, size, ln, col = struct.unpack('<QQII', read(location, 24))
        require((size, ln, col) == (13, line, column)
                and read(relative[location], size) == b'px/src/lib.rs', 'fixture panic location')


def comparable(raw):
    """Ignore checkout-dependent compiler names only. Keep raw rows in the packet."""
    doc = json.loads(raw)
    row, = doc['records']
    named = [row]
    for rel in row['relocations']:
        if rel['offset'] in (0x220, 0x22f):
            prefix = 'anon.' if rel['offset'] == 0x220 else '.data.rel.ro..Lanon.'
            require(re.fullmatch(re.escape(prefix) + r'[0-9a-f]{32}\.[0-9]+(?:\.llvm\.[0-9]+)?',
                                 rel['symbol']), 'anonymous location symbol')
            rel['symbol'] = prefix + ('book' if rel['offset'] == 0x220 else 'oracle')
        elif rel['symbol'].startswith('_R'):
            named.append(rel)
    names = [entry['symbol'] for entry in named]
    demangled = subprocess.check_output(['c++filt', '-s', 'rust', *names], text=True).splitlines()
    for entry, name in zip(named, demangled, strict=True):
        require(name != entry['symbol'] and '[' in name, 'Rust v0 demangler required')
        entry['symbol'] = re.sub(r'\[[0-9a-f]{1,16}\]', '', name)
    return doc


def extract(dest):
    matches = []
    for path in sorted((dest / 'release/deps').glob('mark_collect-*.mark_collect.*-cgu.*.rcgu.o')):
        data = path.read_bytes()
        for name, (body, rows) in v.functions(data).items():
            if all(k in name for k in ('12consume_iter', '15FilterMapFolder', '13ListVecFolder', '10SliceDrain')):
                obj = ELFFile(io.BytesIO(data))
                lsda = obj.get_section_by_name('.gcc_except_table.' + name).data()
                matches.append((name, body, rows, lsda))
    require(len(matches) == 1, 'expected one optimized fold STT_FUNC')
    name, body, rows, lsda = matches[0]
    with (dest / 'release/mark_collect').open('rb') as stream:
        elf = ELFFile(stream)
        symbol, = (s for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name == name)
        start = symbol['st_value']
        fde, = (d for d in elf.get_dwarf_info().EH_CFI_entries()
                if isinstance(d, FDE) and d['initial_location'] == start)
        require(fde['address_range'] == symbol['st_size'] == len(body), 'rebuilt FDE/symbol mismatch')
        source_locations(elf, start)
        sec = elf.get_section_by_name('.gcc_except_table')
        off = fde.lsda_pointer - sec['sh_addr']
        require(0 <= off < sec['sh_size'] and sec.data()[off:off+len(lsda)] == lsda,
                'object/linked exception table mismatch')
    return name, body, rows, lsda


def target_lsda(t):
    frame = t.secs['.eh_frame']
    fde_va = t._fdes[0][VA]
    with v.TARGET.open('rb') as file:
        elf = ELFFile(file)
        cfi = CallFrameInfo(io.BytesIO(elf.get_section_by_name('.eh_frame').data()),
                            frame['size'], frame['addr'], elf.get_dwarf_info().structs, for_eh_frame=True)
        entry = cfi._parse_entry_at(fde_va - frame['addr'])
        require((entry['initial_location'], entry['address_range'], entry.lsda_pointer)
                == (VA, 647, 0x222a00), 'target FDE/LSDA mismatch')
    code = t.read(VA, 647)
    ins = {i.address: i for i in fold.MD.disasm(code, VA)}
    require(len(ins) == 165 and sum(i.size for i in ins.values()) == len(code), 'incomplete target decode')
    fold.ownership(ins)
    rows, raw = fold.parse_lsda(v.data_at(t, entry.lsda_pointer, 64), VA, VA+647, ins)
    require(len(rows) == 5 and len(raw) == 33, 'incorrect LSDA row count or length')
    return raw, rows, ins


def bind(t, body, rows):
    require(len(rows) == len(FIELDS), 'RELA count')
    section = t.secs['.rela.dyn']
    slots = {slot for _, _, _, slot, callee in FIELDS if callee}
    dynamic = {}
    for offset in range(section['offset'], section['offset']+section['size'], 24):
        addr, kind, addend = struct.unpack_from('<QQq', t.blob, offset)
        if addr in slots:
            require(kind == 8 and addr not in dynamic, 'expected one symbol-zero RELATIVE')
            dynamic[addr] = addend
    refs = []
    for row, (off, kind, fragment, slot, callee) in zip(rows, FIELDS):
        require((row['offset'], row['kind'], row['width'], row['addend']) == (off, kind, 4, -4)
                and fragment in row['symbol'], 'unexpected relocation')
        dest = VA + off + 4 + struct.unpack_from('<i', body, off)[0]
        require(dest == slot, 'changed linked displacement')
        ref = dict(offset=off, target=hex(dest))
        if callee:
            require(dynamic[dest] == callee and v.data_at(t, dest, 8) == bytes(8), 'GOT reference mismatch')
            ref['relative'] = hex(callee)
        elif kind == 2:
            path, line, column = v.target_location(t, dest)
            suffix = 'l1/src/' + path.split('l1/src/')[-1]
            expected = ('l1/src/books.rs', 14, 16) if off == 0x220 else (
                'l1/src/clearinghouse/oracle/oracle.rs', 438, 18)
            require((suffix, line, column) == expected, 'panic location mismatch')
            ref['location'] = [suffix, line, column]
        refs.append(ref)
    return refs


def controls(t, target, built, rows):
    bad = bytearray(built)
    for i in (13, 0xed, 0x1f0, 0x258):
        bad[i] ^= 1
        cmp = v.bp.compare(bytes(bad), target, v.strip(rows))
        require(cmp['non_relocation_difference_offsets'] == [i], 'missed instruction corruption')
        bad[i] ^= 1
    for off, *_ in FIELDS:
        corrupt = bytearray(target)
        corrupt[off] ^= 1
        require(v.bp.compare(built, corrupt, v.strip(rows))['relocation_qualified'], 'operand mask')
        try:
            bind(t, corrupt, rows)
        except ValueError as exc:
            require(str(exc) == 'changed linked displacement', 'wrong referent failure')
        else:
            raise ValueError('undetected operand corruption')
    for fn in (lambda: v.bp.compare(built[:-1], target, v.strip(rows)),
               lambda: v.bp.compare(built, target, v.strip(rows + rows[:1])),
               lambda: t.fde_extent(VA+1)):
        try:
            fn()
        except ValueError:
            continue
        raise ValueError('missing rejection')
    return dict(instructions=4, masked_referents=8, extent_overlap_and_start=3)


def record(t, result):
    name, built, rows, lsda = result
    require(t.fde_extent(VA) == len(built) == 647, 'unexpected extent')
    raw, sites, ins = target_lsda(t)
    require(lsda == raw + bytes(3), 'exception table differs')
    target = t.read(VA, len(built))
    cmp = v.bp.compare(built, target, v.strip(rows))
    require(cmp['relocation_qualified'] and cmp['raw_equal_bytes'] == 616, 'unmasked difference')
    references = bind(t, target, rows)
    tests = controls(t, target, built, rows)
    print('PASS fold 0x24e5d00..0x24e5f87, 647 bytes, 165 instructions, 616 raw, 615/615 outside 8 fields')
    print('PASS all 33 LSDA bytes, 5 rows, 4 landing pads and all 8 target referents')
    print('PASS negative controls', tests)
    fde_va = t._fdes[0][VA]
    return dict(start=VA, end=VA+len(built), fde_va=hex(fde_va), symbol=name, relocations=rows,
                references=references, controls=tests, target_body_sha256=v.sha(target),
                source_body_sha256=v.sha(built), source_offset=0, instructions=len(ins),
                lsda=dict(target='0x222a00', raw=raw.hex(), object_padding=3, rows=sites), **cmp)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true', help='regenerate local evidence only')
    args = ap.parse_args()
    if not __debug__:
        raise SystemExit('reader requires Python assertions')
    os.chdir(ROOT)
    require(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip() == RUST, 'wrong compiler')
    t = v.Target()
    require(v.sha(t.blob) == SHA, 'wrong artifact')
    print('RE-007 #3916', HERE.name, 'Linux x86-64 #115', SHA)
    print('Base', BASE, RUST, 'Python', sys.version.split()[0], 'Capstone', capstone.__version__,
          'pyelftools', elftools.__version__)
    print('CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 CARGO_NET_OFFLINE=true RAYON_NUM_THREADS=1 RUSTFLAGS=', FLAGS)
    print('Baseline complete fold 636/647 bytes, not aligned')
    (ROOT / 'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=os.getenv('MARK_TMPDIR', ROOT/'work'), prefix='risk-mark-') as tmp:
        builds = []
        for idx in range(2):
            dest = Path(tmp) / str(idx)
            run(COMPILE, dest)
            builds.append(extract(dest))
            print('Build', idx+1, 'complete fold SHA-256', v.sha(builds[-1][1]))
        require(builds[0] == builds[1], 'compiler outputs differ')
        run(TEST, dest)
    doc = dict(task='RE-007', issue=3916, component='risk', release=115, target_sha256=SHA,
               reference=BASE, compiler=RUST, flags=FLAGS, command=COMPILE,
               records=[record(t, builds[0])])
    for filename, data in [('bodies.bin', builds[0][1]), ('records.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        path = HERE/filename
        if args.write:
            path.write_bytes(data)
        prior = path.read_bytes()
        if filename == 'records.json':
            require(comparable(data) == comparable(prior), 'stale '+filename)
        else:
            require(data == prior, 'stale '+filename)
    print('PASS selected body, relocations and exception bytes identical across two clean builds')


if __name__ == '__main__':
    main()
