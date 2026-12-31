"""Six timed order placement copies of node #115 against spot.rs and perp.rs. Static: nothing built is run.

Default: check bodies.bin and records.json against the node. --rebuild: also compile and compare.
--generate: compile and write both files.
"""
import argparse
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress
import elf_index

TARGET_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TOOLCHAIN = 'rustc 1.95.0 (59807616e 2026-04-14)'
FLAGS = ['--edition=2021', '--target=x86_64-unknown-linux-gnu', '-Copt-level=3', '-Coverflow-checks=yes', '-Awarnings',
         '-Clto=thin', '-Csave-temps', '--crate-name=p', '-Cdefault-linker-libraries=no',
         '-Cllvm-args=-import-instr-limit=30', '-Clinker=true']
# (start, size, source, layout)
COPIES = [(0x55F8B70, 1813, 'spot', 'exl'), (0x55F9290, 1813, 'spot', 'exm'), (0x2C6B3B0, 1813, 'spot', 'exm'),
          (0x55F7E00, 1834, 'perp', 'exl'), (0x55F7090, 1834, 'perp', 'exm'), (0x2C6A640, 1834, 'perp', 'exm')]
BUILDS = [('spot', 'exl'), ('spot', 'exm'), ('perp', 'exl'), ('perp', 'exm')]
# The two changes, undone one at a time: each must bring its differences back.
STAGED = '*t,rows,extra,u:NonZeroU64::MIN}; unsafe{ (&raw mut origin).cast::<u64>().add(10).write(*u) };'
CONTROLS = {
    'spot, origin in one step': ('spot', STAGED, '*t,rows,extra,u:unsafe{std::mem::transmute(*u)}};', 60),
    'perp, origin in one step': ('perp', STAGED, '*t,rows,extra,u:unsafe{std::mem::transmute(*u)}};', 56),
    'perp, order before ak': ('perp', '(&raw mut (*p).ak).write(&a); (&raw mut (*p).order).write(*order);',
                              '(&raw mut (*p).order).write(*order); (&raw mut (*p).ak).write(&a);', None),
}


def _strict_object_pairs_225_0304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def sha(b):
    return hashlib.sha256(b).hexdigest()


def need(ok, message):
    if not ok:
        raise ValueError(message)


def body_of(obj):
    """(body, relocations) of the `vv_` timing wrapper in one ELF64 object, or None."""
    shoff = struct.unpack_from('<Q', obj, 40)[0]
    entsize, count, _ = struct.unpack_from('<HHH', obj, 58)
    sh = [struct.unpack_from('<IIQQQQIIQQ', obj, shoff + i * entsize) for i in range(count)]
    symtab = next(s for s in sh if s[1] == 2)
    base = sh[symtab[6]][4]
    syms = [struct.unpack_from('<IBBHQQ', obj, p) for p in range(symtab[4], symtab[4] + symtab[5], 24)]

    def name(s):
        return obj[base + s[0]:obj.index(b'\0', base + s[0])].decode()
    for s in syms:
        if s[1] & 15 == 2 and 0 < s[3] < count and 'vv_' in name(s):
            need(s[4] == 0 and s[5] == sh[s[3]][5], 'function does not fill its section')
            rel = [dict(offset=o, kind=i & 0xffffffff, addend=a, symbol=name(syms[i >> 32]))
                   for r in sh if r[1] == 4 and r[7] == s[3]
                   for o, i, a in (struct.unpack_from('<QQq', obj, p) for p in range(r[4], r[4] + r[5], 24))]
            return obj[sh[s[3]][4]:sh[s[3]][4] + s[5]], sorted(rel, key=lambda r: r['offset'])
    return None


def build(source, layout, old=None, new=None):
    text = (HERE / f'{source}.rs').read_text()
    if old:
        need(text.count(old) == 1, 'control anchor')
        text = text.replace(old, new)
    with tempfile.TemporaryDirectory() as d:
        need(subprocess.run(['rustc', '+1.95.0', '--version'], capture_output=True, text=True).stdout.strip()
             == TOOLCHAIN, 'toolchain')
        Path(d, 'p.rs').write_text(text)
        cfg = ['--cfg', 'exl'] if layout == 'exl' else []
        r = subprocess.run(['rustc', '+1.95.0', *FLAGS, *cfg, 'p.rs', '-o', 'p'], cwd=d, capture_output=True, text=True)
        need(r.returncode == 0, r.stderr[-2000:])
        hits = [b for o in sorted(Path(d).glob('*.rcgu.o')) if (b := body_of(o.read_bytes()))]
    need(len(hits) == 1, 'expected one vv_ body')
    return hits[0]


def rel_only(rel):
    return [{k: r[k] for k in ('offset', 'kind', 'addend')} for r in rel]


def native(node, start, size):
    text = next(s for s in elf_index.sections(node) if s['name'] == '.text')
    off = text['offset'] + start - text['address']
    return node[off:off + size]


def destinations(code, start, rel):
    """Address each relocated field of the node refers to (PC-relative, 4-byte fields)."""
    tail = {2: 4, 4: 4, 9: 4, 41: 4, 42: 4}
    return [start + r['offset'] + tail[r['kind']] + struct.unpack_from('<i', code, r['offset'])[0] for r in rel]


def check(node, blob, doc):
    need(sha(node) == TARGET_SHA, 'target digest')
    need([(r['start'], r['end'] - r['start'], r['source'], r['layout']) for r in doc['records']] == COPIES, 'copies')
    named = {}
    for r in doc['records']:
        size = r['end'] - r['start']
        code, body = native(node, r['start'], size), blob[r['source_offset']:r['source_offset'] + size]
        need(sha(code) == r['target_body_sha256'] and sha(body) == r['source_body_sha256'], 'body digest')
        cmp = byte_progress.compare(body, code, rel_only(r['relocations']))
        need(not cmp['non_relocation_difference_offsets'], 'bytes differ outside relocated fields')
        need(cmp['relocation_bytes'] == 4 * len(r['relocations']), 'relocation fields overlap')
        found = destinations(code, r['start'], r['relocations'])
        need(found == r['destinations'], 'destinations')
        # One external symbol must mean one node address in all six copies, and the reverse.
        for q, to in zip(r['relocations'], found):
            if q['symbol'] and not q['symbol'].startswith(('.L', '_ZN')):
                need(named.setdefault(q['symbol'].split('.llvm.')[0], to) == to, 'one symbol, two destinations')
    need(len(set(named.values())) == len(named), 'two symbols, one destination')
    return named


def generate():
    built = {b: build(*b) for b in BUILDS}
    blob, at = b'', {}
    for b in BUILDS:
        at[b], blob = len(blob), blob + built[b][0]
    node = (ROOT / byte_progress_target()).read_bytes()
    records = []
    for start, size, source, layout in COPIES:
        body, rel = built[source, layout]
        need(len(body) == size, f'{start:#x}: built {len(body)} bytes')
        code = native(node, start, size)
        records.append(dict(start=start, end=start + size, source=source, layout=layout, source_offset=at[source, layout],
                            target_body_sha256=sha(code), source_body_sha256=sha(body), relocations=rel,
                            destinations=destinations(code, start, rel)))
    return blob, dict(target_sha256=TARGET_SHA, toolchain=TOOLCHAIN, flags=FLAGS, records=records)


def byte_progress_target():
    return 'artifacts/node/115/hl-node'


def controls():
    node = (ROOT / byte_progress_target()).read_bytes()
    for name, (source, old, new, expected) in CONTROLS.items():
        start, size = next(c[:2] for c in COPIES if c[2:] == (source, 'exm'))
        body, rel = build(source, 'exm', old, new)
        differ = (len(byte_progress.compare(body, native(node, start, size), rel_only(rel))
                      ['non_relocation_difference_offsets']) if len(body) == size else None)
        need(differ is None or differ > 0, f'{name}: control matches')
        need(expected is None or differ == expected, f'{name}: {differ} differences')
        yield name, len(body), differ


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--generate', action='store_true')
    p.add_argument('--rebuild', action='store_true')
    a = p.parse_args()
    if a.generate or a.rebuild:
        blob, doc = generate()
        text = json.dumps(doc, indent=1) + '\n'
        if a.generate:
            (HERE / 'bodies.bin').write_bytes(blob)
            (HERE / 'records.json').write_text(text)
        need((HERE / 'bodies.bin').read_bytes() == blob and (HERE / 'records.json').read_text() == text, 'not reproduced')
        print('PASS rebuild: bodies.bin', sha(blob))
    blob, doc = (HERE / 'bodies.bin').read_bytes(), json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_225_0304)
    named = check((ROOT / byte_progress_target()).read_bytes(), blob, doc)
    for r in doc['records']:
        n = 4 * len(r['relocations'])
        print(f"PASS {r['start']:#x} {r['source']} {r['layout']}: {r['end'] - r['start']} bytes, {n} relocated, 0 other differences")
    print('PASS', len(named), 'external symbols, one node address each')
    if a.rebuild:
        for name, size, differ in controls():
            print(f'PASS control ({name}): {size} bytes, ' + ('other length' if differ is None else f'{differ} differences'))


if __name__ == '__main__':
    main()
