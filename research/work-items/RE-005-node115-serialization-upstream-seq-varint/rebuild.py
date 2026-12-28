#!/usr/bin/env python3
"""RE-005: five node #115 functions rebuilt from bincode 2.0.1 with small fork patches, relocation-qualified.

Target: artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

  rebuild.py --check       compare the committed compiled bodies with the target FDE extents
  rebuild.py --rebuild     rebuild with rustc 1.95.0 and require identical outputs
  rebuild.py --write       --rebuild, then write bodies.bin and records.json
  rebuild.py --negatives   leave out one patch at a time, and corrupt a committed body

harness/vendor holds unmodified bincode 2.0.1 (MIT) and unty 0.0.4 (MIT OR Apache-2.0); the patches go on a temporary
copy, built offline with an empty Cargo home. The first three patches and the ELF reader come from the packet
RE-008-node115-vecdeque-entry-size-encode.
Relocation fields stay as the harness linker wrote them; their #115 destinations are read and checked, not placed.
The captured binary is parsed, never executed, and the harness libraries are never loaded.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / 'research/work-items'


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


base = load('u8x32_rebuild', ITEMS / 'RE-005-node115-serialization-newtype-u8x32-decode/rebuild.py')
vdq = load('vdq_verify', ITEMS / 'RE-008-node115-vecdeque-entry-size-encode/verify.py')
check, sha, compare, read_va, masked = base.check, base.sha, base.compare, base.read_va, base.masked

# (name, file, old text, new text, reason). The three PATCHES of the vdq packet are applied first.
PATCHES = [
    ('extra-error-variant', 'src/error.rs',
     '        additional: usize,\n    },\n\n    /// The given configuration limit was exceeded\n    LimitExceeded,\n',
     '        additional: usize,\n    },\n\n    /// Present in #115.\n    InvalidBytesLength,\n\n'
     '    /// The given configuration limit was exceeded\n    LimitExceeded,\n',
     '#115 numbers InvalidIntegerType 3 and Ok 0x12, one more than bincode 2.0.1'),
    ('public-varint', 'src/lib.rs', 'pub(crate) mod varint;', 'pub mod varint;',
     'build device: lets the harness name varint_decode_i64 directly'),
    ('slice-instance', 'src/de/read.rs', "impl<'storage> BorrowReader<'storage> for SliceReader<'storage> {\n",
     '/// Instantiates the u64 decoder for `SliceReader` in this crate.\n'
     "pub fn slice_varint_u64(\n    read: &mut SliceReader<'_>,\n    endian: crate::config::Endianness,\n"
     ') -> Result<u64, DecodeError> {\n    crate::varint::varint_decode_u64(read, endian)\n}\n\n'
     "impl<'storage> BorrowReader<'storage> for SliceReader<'storage> {\n",
     'rustc then shares the cold helpers of this crate, and later crates call them through the GOT as #115 does'),
    ('inline-u64', 'src/enc/impls.rs', 'impl Encode for u64 {\n', 'impl Encode for u64 {\n    #[inline(always)]\n',
     'the length goes to the varint writer by value, with no u64 encode call in between'),
    ('inline-array', 'src/enc/impls.rs', 'impl<T, const N: usize> Encode for [T; N]\nwhere\n    T: Encode,\n{\n',
     'impl<T, const N: usize> Encode for [T; N]\nwhere\n    T: Encode,\n{\n    #[inline]\n',
     'the 20-byte write is inlined into 0x5826990'),
    ('inline-pair', 'src/enc/impl_tuples.rs', '    A: Encode,\n    B: Encode,\n{\n',
     '    A: Encode,\n    B: Encode,\n{\n    #[inline(always)]\n', 'the pair encoder is inlined into the loop'),
    ('outline-triple', 'src/enc/impl_tuples.rs', '    A: Encode,\n    B: Encode,\n    C: Encode,\n{\n',
     '    A: Encode,\n    B: Encode,\n    C: Encode,\n{\n    #[inline(never)]\n',
     'the signature tuple encoder is a separate #115 function'),
    ('outline-vec', 'src/features/impl_alloc.rs', 'impl<T> Encode for Vec<T>\nwhere\n    T: Encode,\n{\n',
     'impl<T> Encode for Vec<T>\nwhere\n    T: Encode,\n{\n    #[inline(never)]\n',
     'build device: the harness has one caller per encoder, so it would otherwise be inlined'),
    ('outline-deque', 'src/features/impl_alloc.rs', 'impl<T> Encode for VecDeque<T>\nwhere\n    T: Encode,\n{\n',
     'impl<T> Encode for VecDeque<T>\nwhere\n    T: Encode,\n{\n    #[inline(never)]\n', 'build device, as for Vec'),
]
# target start -> (program, symbol parts, size, text each call destination's registered label must contain, in order)
VARINT, SIGNATURE, GROW = 'varint_encode_u64::<VecWriter>', 'Consensus signing signature', 'do_reserve_and_handle'
COLD = ['varint_decode_u64_slow', 'cold_invalid_int']
WINDOWS = {
    0x2935ae0: ('decode', ['varint_decode_i64'], 357, COLD),
    0x5659e00: ('decode', ['varint_decode_i64'], 357, COLD),
    0x2935c50: ('encode', ['varint_encode_u32'], 476, [GROW] * 5),
    0x5826990: ('encode', ['VecDeque'], 385, [VARINT, 'packed-time bincode VecWriter', GROW]),
    0x5b56d20: ('encode', ['Vec$LT$T$GT$$GT$6encode'], 235, [VARINT, SIGNATURE]),
}
PC32, PLT32, GOTPCREL, RELATIVE = 2, 4, 9, 8


FORK_MANIFEST = """[package]
name = "bincode"
version = "2.0.1"
edition = "2021"
license = "MIT"

[features]
alloc = []
std = ["alloc"]

[dependencies]
unty = { path = "../../vendor/unty-0.0.4" }
"""


def make_fork(dst, skip):
    """Copy the vendored, unmodified bincode 2.0.1 and apply the patches to the copy."""
    shutil.copytree(HERE / 'harness/vendor/bincode-2.0.1', dst)
    (dst / 'Cargo.toml').write_text(FORK_MANIFEST, encoding="utf-8")
    todo = [(p[0], vdq.fill(p[1]), vdq.fill(p[2])) for p in vdq.PATCHES]
    todo += [p[1:4] for p in PATCHES if p[0] not in skip]
    for rel, old, new in todo:
        text = (dst / rel).read_text(encoding="utf-8")
        check(text.count(old) == 1, f'patch anchor in {rel}: {old[:60]!r}')
        (dst / rel).write_text(text.replace(old, new), encoding="utf-8")


def build(program, skip=()):
    (ROOT / 'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        ws = Path(tmp) / 'harness'
        shutil.copytree(HERE / 'harness', ws)
        make_fork(ws / 'z_forks/bincode-fork', skip)
        env = {k: v for k, v in os.environ.items() if k not in ('RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS')}
        # An empty Cargo home proves that nothing outside this packet is needed.
        env.update(CARGO_TARGET_DIR=str(Path(tmp) / 'target'), CARGO_HOME=str(Path(tmp) / 'home'))
        subprocess.run([*vdq.BUILD, '-p', 'seq_' + program], cwd=ws, env=env, check=True, capture_output=True)
        return vdq.Elf((Path(tmp) / f'target/release/libseq_{program}.so').read_bytes())


def functions(elf, parts):
    """Distinct compiled functions whose symbol contains every part, with their relocation fields."""
    rela = list(struct.iter_unpack('<QQq', elf.sec('.rela.text')))
    out = {}
    for name, kind, va, size in elf.symbols():
        if kind == 2 and size and all(p in name for p in parts):
            rel = [dict(offset=o - va, type=i & 0xffffffff, addend=a, width=4) for o, i, a in rela if va <= o < va + size]
            body = elf.read(va, size)
            out[sha(masked(body, [dict(offset=r['offset'], kind=r['type']) for r in rel]))] = (name, body, rel)
    return list(out.values())


def slot(data, secs, va):
    """Addend of the R_X86_64_RELATIVE relocation that fills a GOT slot."""
    s = next(s for s in secs if s['name'] == '.rela.dyn')
    for off, info, addend in struct.iter_unpack('<QQq', data[s['offset']:s['offset'] + s['size']]):
        if off == va and info & 0xffffffff == RELATIVE:
            return addend
    raise SystemExit(f'FAIL: no RELATIVE relocation at {va:#x}')


def jump_table(read, table, start, size):
    """Offsets in the function of the jump table entries, up to the first that leaves it."""
    out = []
    for n in range(4):
        dest = table + struct.unpack('<i', read(table + 4 * n, 4))[0] - start
        check(0 <= dest < size, 'jump table entry leaves the function')
        out.append(dest)
    return out


def candidate(elf, va, target):
    """The one compiled function that equals the target outside its relocation fields."""
    _, parts, size, _ = WINDOWS[va]
    hits = [f for f in functions(elf, parts) if len(f[1]) == size and compare(f[1], target, f[2])['relocation_qualified']]
    check(len(hits) == 1, f'{va:#x}: {len(hits)} compiled functions match')
    return hits[0]


def describe(data, secs, rows, registry, va, target, elf, name, rel):
    """Read every #115 relocation destination and require the expected, already registered function there."""
    starts, want, notes = {q['start'] for q in rows}, list(WINDOWS[va][3]), []
    compiled_start = next(v for n, k, v, _ in elf.symbols() if n == name and k == 2)
    for r in rel:
        dest = va + r['offset'] + 4 + struct.unpack_from('<i', target, r['offset'])[0]
        if r['type'] == PC32:
            here = compiled_start + r['offset']
            ours = here + 4 + struct.unpack('<i', elf.read(here, 4))[0]
            entries = jump_table(elf.read, ours, compiled_start, len(target))
            check(entries == jump_table(lambda v, n: read_va(data, secs, v, n), dest, va, len(target)), 'equal jump tables')
            notes.append(dict(offset=r['offset'], target_destination=hex(dest), operand='jump table', entries=entries))
            continue
        check(r['type'] in (PLT32, GOTPCREL), 'call relocation')
        callee = slot(data, secs, dest) if r['type'] == GOTPCREL else dest
        w = registry.get(callee)
        check(callee in starts and w and want and want.pop(0) in w['label'], f'{va:#x}+{r["offset"]} callee {callee:#x}')
        notes.append(dict(offset=r['offset'], target_destination=hex(callee), registry_window=w['id'],
                          operand='call through GOT slot ' + hex(dest) if r['type'] == GOTPCREL else 'call'))
    check(not want, f'{va:#x}: every expected call was seen')
    return notes


def report(data, secs, rows):
    ends = {q['start']: q['end'] for q in rows}
    registry = {w['start']: w for w in base.load_registry(ROOT)['windows'] if w.get('target') == 'node115'}
    elves = {p: build(p) for p in ('decode', 'encode')}
    records, blob = [], b''
    for va, (program, _, size, _) in WINDOWS.items():
        check(ends.get(va) == va + size, f'FDE extent {va:#x}')
        target = read_va(data, secs, va, size)
        name, body, rel = candidate(elves[program], va, target)
        notes = describe(data, secs, rows, registry, va, target, elves[program], name, rel)
        c = compare(body, target, rel)
        same = [q['start'] for q in rows if q['end'] - q['start'] == size and compare(
            body, read_va(data, secs, q['start'], size), rel)['relocation_qualified']]
        check(same == [v for v in WINDOWS if v in same] and va in same, 'same-shape FDEs are windows of this packet')
        records.append(dict(program=program, symbol=name[:name.rindex('17h')], start=va, end=va + size, bytes=size,
                            raw_equal_bytes=c['raw_equal_bytes'], non_relocation_diffs=0,
                            target_body_sha256=sha(target), source_offset=len(blob), source_length=size,
                            source_body_sha256=sha(body), relocations=rel, destinations=notes,
                            basis='Complete #115 .eh_frame FDE; bincode 2.0.1 plus the fork patches of rebuild.py, rustc '
                                  f'1.95.0 (opt-level=3, ThinLTO); {len(rel)} recorded relocations, not placed'))
        blob += body
    total = dict(windows=len(records), bytes=len(blob), raw_equal_bytes=sum(r['raw_equal_bytes'] for r in records),
                 relocations=sum(len(r['relocations']) for r in records))
    return dict(target=dict(path=base.TARGET, sha256=base.SHA256), rustc='1.95.0 (59807616e 2026-04-14)',
                build=vdq.BUILD, upstream='bincode 2.0.1, vendored unmodified in harness/vendor',
                patches=[dict(name='vdq-' + str(i), file=p[0], why=p[3]) for i, p in enumerate(vdq.PATCHES)]
                + [dict(name=p[0], file=p[1], why=p[4]) for p in PATCHES], records=records, total=total), blob


def committed():
    return json.loads((HERE / 'records.json').read_text(encoding="utf-8")), (HERE / 'bodies.bin').read_bytes()


def check_committed(data, secs, rows, rec, blob):
    ends = {q['start']: q['end'] for q in rows}
    for r in rec['records']:
        body = blob[r['source_offset']:r['source_offset'] + r['source_length']]
        check(ends.get(r['start']) == r['end'] and len(body) == r['bytes'], f"{r['start']:#x} FDE extent")
        c = compare(body, read_va(data, secs, r['start'], r['bytes']), r['relocations'])
        check(sha(body) == r['source_body_sha256'] and c['relocation_qualified'], f"{r['start']:#x} relocation-qualified")
        print(f"OK {r['start']:#x}..{r['end']:#x} {c['equal_non_relocation_bytes']}/{c['non_relocation_bytes']} "
              f"non-relocation B, {c['raw_equal_bytes']}/{c['bytes']} raw, {len(r['relocations'])} relocations")
    print(f"CHECK OK: {rec['total']['windows']} windows, {rec['total']['bytes']} B relocation-qualified")


def negatives(data, secs, rows):
    for skip, va in (('extra-error-variant', 0x2935ae0), ('slice-instance', 0x2935ae0), ('inline-u64', 0x5826990),
                     ('inline-array', 0x5826990), ('inline-pair', 0x5826990), ('inline-u64', 0x5b56d20),
                     ('outline-triple', 0x5b56d20)):
        program, parts, size, _ = WINDOWS[va]
        target, found = read_va(data, secs, va, size), functions(build(program, (skip,)), parts)
        check(not any(len(b) == size and compare(b, target, rel)['relocation_qualified'] for _, b, rel in found),
              'a build without ' + skip + ' must not match')
        diffs = sorted(compare(b, target, rel)['non_relocation_bytes'] - compare(b, target, rel)['equal_non_relocation_bytes']
                       for _, b, rel in found if len(b) == size)
        print(f'NEGATIVE without {skip}: {va:#x} ({size} B) not reproduced; compiled sizes {sorted(len(b) for _, b, _ in found)}'
              + (f', same-size candidates differ in {diffs} bytes' if diffs else ''))
    rec, blob = committed()
    try:
        check_committed(data, secs, rows, rec, bytes([blob[0] ^ 1]) + blob[1:])
    except SystemExit as e:
        print('NEGATIVE corrupted body rejected:', e)
    else:
        raise SystemExit('FAIL: corrupted body accepted')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    for f in ('--check', '--rebuild', '--write', '--negatives'):
        g.add_argument(f, action='store_true')
    a = ap.parse_args()
    data, secs, rows = base.load_target()
    if a.check:
        return check_committed(data, secs, rows, *committed())
    if a.negatives:
        return negatives(data, secs, rows)
    rec, blob = report(data, secs, rows)
    if a.write:
        (HERE / 'records.json').write_text(json.dumps(rec, indent=1) + '\n', encoding="utf-8")
        (HERE / 'bodies.bin').write_bytes(blob)
    check((rec, blob) == committed(), 'rebuild differs from committed outputs')
    for r in rec['records']:
        print(f"REBUILT {r['start']:#x} {r['bytes']} B: "
              + ', '.join(f"+{d['offset']} {d['operand']} -> {d['target_destination']}" for d in r['destinations']))
    print(f"REBUILD OK: {rec['total']['windows']} windows, {rec['total']['bytes']} B relocation-qualified")


if __name__ == '__main__':
    main()
