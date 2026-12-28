#!/usr/bin/env python3
"""RE-002 #11363: predict the .rela.dyn RELATIVE records of the RocksDB/Snappy data run of node #115.

MIT. A RELATIVE record is (slot address, 8, target address). Both addresses follow from a source link:

  1. rust-lld orders the sections of the GCC-built archives (50 C roots of
     RE-002-node115-rocksdb-snappy-source-link). Only the order is used.
  2. .text sections get one translation. It must reproduce all 10,221 FDE extents, and each of the
     7,226 census functions must have the compiled body recorded there.
  3. .data.rel.ro and .data sections are packed in link order. Their start comes from RIP-relative
     operands of placed functions, and every such operand must agree.
  4. .rodata sections (type names) are packed in link order from an anchor with unique contents, and
     the whole run must equal the node.
  5. Every R_X86_64_64 of a packed data section to a defined symbol gives one record.

.rela.dyn is never an input to steps 1-5: it is read afterwards, to compare.

  predict.py --build DIR   DIR holds librocksdb.a and libsnappy.a from build.sh; writes the outputs
  predict.py --check       recompute rela.bin from the committed tables and compare with the node
  predict.py --self-test   corruption controls
"""
import argparse
import bisect
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402

TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
LINK = ROOT / 'research/work-items/RE-002-node115-rocksdb-snappy-source-link'
PACKET = 'research/work-items/' + HERE.name
SHARD = 'research/data-windows/pr-triage-a-rela-dyn-rocksdb.json'
GROUPS = ('.data.rel.ro', '.data')
OUTPUTS = ('sections.tsv', 'relocations.tsv', 'rela.bin')


def require(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def align(va, width):
    return va + -va % max(width, 1)


class Node:
    def __init__(self):
        self.data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        require(sha(self.data) == TARGET, 'target digest')
        self.secs = {s['name']: s for s in sections(self.data)}

    def read(self, name, va, size):
        s = self.secs[name]
        require(s['address'] <= va and va + size <= s['address'] + s['size'], f'{va:#x} outside {name}')
        at = s['offset'] + va - s['address']
        return self.data[at:at + size]

    def relative(self):
        """The RELATIVE prefix of .rela.dyn: record address and bytes by slot."""
        s = self.secs['.rela.dyn']
        blob = self.data[s['offset']:s['offset'] + s['size']]
        out = {}
        for i, (slot, info, _) in enumerate(struct.iter_unpack('<QQq', blob)):
            if info == 8:
                out[slot] = (s['address'] + 24 * i, blob[24 * i:24 * i + 24])
        return out


# ---- source link ----------------------------------------------------------------------------------

def load_link():
    import runpy
    return runpy.run_path(str(LINK / 'rebuild.py'))


def link_order(lib, directory, tmp):
    """Objects of the two archives and the probe address of every retained input section."""
    libs = [directory / 'librocksdb.a', directory / 'libsnappy.a']
    objects = {}
    for path in libs:
        for unit, obj in lib['members'](path.read_bytes()):
            require(unit not in objects, 'duplicate archive member ' + unit)
            objects[unit] = obj
    require(len(objects) == 314, 'archive member count')
    sysroot = subprocess.check_output(['rustc', '+1.95.0', '--print', 'sysroot'], text=True).strip()
    linker = Path(sysroot) / 'lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld'
    roots = (LINK / 'roots.txt').read_text(encoding="utf-8").splitlines()
    subprocess.run([linker, '-flavor', 'gnu', '-pie', '-e', 'rocksdb_open', '--gc-sections',
                    '--unresolved-symbols=ignore-all', *['-u' + r for r in roots], *libs,
                    '-Map=' + str(tmp / 'map'), '-o', tmp / 'layout'], check=True)
    mapped, pool = {}, []
    for line in (tmp / 'map').read_text(encoding="utf-8").splitlines():
        if '<internal>:(.rodata.cst2)' in line:
            addr, _, size = line.split(None, 3)[:3]
            pool.append((int(addr, 16), int(size, 16)))
        if ':(.' not in line or ':(.eh_frame' in line or '.a(' not in line:
            continue
        addr, _, _, _, section = line.split(None, 4)
        unit, name = re.search(r'\.a\(([^)]+)\):\((.+)\)$', section).groups()
        index = objects[unit].byname[name]
        require((unit, index) not in mapped, 'ambiguous section name')
        mapped[unit, index] = int(addr, 16)
    require(len(pool) == 1, 'one merged two-byte pool')
    return objects, mapped, pool[0]


def pack(objects, entries, start):
    positions, cursor = {}, start
    for _, u, i in entries:
        cursor = align(cursor, objects[u].sec[i][8])
        positions[u, i] = cursor
        cursor += objects[u].sec[i][5]
    return positions, cursor


def code_anchor(node, objects, placed, group, entries):
    """The one start of a data run that satisfies every disp32 operand of the placed functions.

    Padding inside the run depends on the start modulo the widest alignment, so each residue is tried.
    """
    members = {(u, i) for _, u, i in entries}
    uses = []
    for (u, i), va in placed.items():
        obj = objects[u]
        for off, kind, (_, _, owner, value), addend in obj.relocations(i):
            if kind == 2 and (u, owner) in members:
                disp, = struct.unpack('<i', node.read('.text', va + off, 4))
                uses.append(((u, owner), va + off + disp - addend - value))
    require(uses, group + ': no code operand')
    width = max(objects[u].sec[i][8] for _, u, i in entries)
    found = set()
    for residue in range(0, width):
        positions, _ = pack(objects, entries, residue)
        if min(positions.values()) != residue:  # the run starts at its first section
            continue
        starts = {va - positions[key] + residue for key, va in uses}
        if len(starts) == 1 and next(iter(starts)) % width == residue:
            found |= starts
    require(len(found) == 1, f'{group}: {len(found)} starts satisfy all {len(uses)} code operands')
    return found.pop(), len(uses)


def build(node, directory):
    from elftools.elf.elffile import ELFFile
    import io
    lib = load_link()
    rows, _ = lib['read_censuses']()
    frames = {r['start']: r for r in lib['prior'].fde_extents(node.data)[1] if r['section'] == '.text'}
    with tempfile.TemporaryDirectory() as tmp:
        objects, mapped, pool = link_order(lib, directory, Path(tmp))
    placed, _, shift = lib['linked_text'](objects, mapped, rows, frames)

    groups = defaultdict(list)
    for (u, i), va in mapped.items():
        name = objects[u].names[i]
        for group in ('.data.rel.ro', '.rodata', '.data'):
            if name == group or name.startswith(group + '.'):
                groups[group].append((va, u, i))
                break
    where, report, table = dict(placed), {}, []
    for group in GROUPS:
        entries = sorted(groups[group])
        start, uses = code_anchor(node, objects, placed, group, entries)
        positions, stop = pack(objects, entries, start)
        for (u, i), va in positions.items():
            body = objects[u].data(i)
            require(node.read(group, va, len(body)) == body, f'{group} section at {va:#x} differs')
        where.update(positions)
        report[group] = dict(start=start, end=stop, sections=len(positions), agreeing_code_operands=uses)

    # Type names: packed in link order from the first section, whose contents occur once. lld puts its
    # merged pool of two-byte constants inside this run.
    entries = sorted(groups['.rodata'] + [(pool[0], None, None)], key=lambda e: e[0])
    ro = node.secs['.rodata']
    blob = node.read('.rodata', ro['address'], ro['size'])
    _, u, i = entries[0]
    first = objects[u].data(i)
    require(blob.count(first) == 1, 'read-only anchor')
    start = stop = ro['address'] + blob.index(first)
    equal = 0
    for _, u, i in entries:
        if u is None:
            stop = align(stop, 2) + pool[1]
            continue
        va = align(stop, objects[u].sec[i][8])
        body = objects[u].data(i)
        stop = va + len(body)
        if objects[u].names[i].startswith('.rodata._ZTS'):
            require(node.read('.rodata', va, len(body)) == body, f'type name at {va:#x} differs')
            where[u, i] = va
            equal += 1
    report['.rodata'] = dict(start=start, end=stop, type_names=equal)

    public = lib['symbol_locations'](objects, where)
    names_of, relocs, skipped = {}, [], Counter()
    for group in GROUPS:
        for _, u, i in sorted(groups[group]):
            obj, va = objects[u], where[u, i]
            for off, kind, (symbol, _, owner, value), addend in obj.relocations(i):
                require(kind == 1, 'data relocation kind')
                if (u, owner) in where:
                    home, base = obj.names[owner], where[u, owner]
                elif symbol in public:
                    home, base, value = symbol, public[symbol], 0
                else:
                    skipped[symbol or obj.names[owner]] += 1
                    continue
                relocs.append((va + off, va, off, symbol or '-', home, base, value + addend))
            table.append((group, va, obj.sec[i][5], obj.sec[i][8], u, obj.names[i]))
    require(len({r[0] for r in relocs}) == len(relocs), 'duplicate slot')
    relocs.sort()
    report['relocations'] = dict(predicted=len(relocs), undefined_symbols=dict(sorted(skipped.items())))
    report['text'] = dict(sections=len(placed), census_bodies=len(rows), translation=shift)
    report['archives'] = {n: sha((directory / n).read_bytes()) for n in ('librocksdb.a', 'libsnappy.a')}
    (HERE / 'sections.tsv').write_text('group\taddress\tsize\talign\tobject\tsection\n' + ''.join(
        f'{g}\t{va:x}\t{size}\t{al}\t{u}\t{n}\n' for g, va, size, al, u, n in table), encoding="utf-8")
    (HERE / 'relocations.tsv').write_text('section_address\toffset\tsymbol\ttarget_section\ttarget_address\taddend\n' + ''.join(
        f'{va:x}\t{off}\t{sym}\t{home}\t{base:x}\t{add}\n' for _, va, off, sym, home, base, add in relocs), encoding="utf-8")
    return report


# ---- committed tables -----------------------------------------------------------------------------

def rows_of(name):
    lines = (HERE / name).read_text(encoding="utf-8").splitlines()
    head = lines[0].split('\t')
    return [dict(zip(head, line.split('\t'), strict=True)) for line in lines[1:]]


def records(relocs):
    """The predicted records, in the order lld writes RELATIVE records (by slot address)."""
    out = [(int(r['section_address'], 16) + int(r['offset']), int(r['target_address'], 16) + int(r['addend']))
           for r in relocs]
    return sorted(out)


def compare(node, secs, relocs, dyn=None):
    dyn = node.relative() if dyn is None else dyn
    cursor = {}
    for s in secs:
        va, size = int(s['address'], 16), int(s['size'])
        if s['group'] in cursor:
            require(align(cursor[s['group']], int(s['align'])) == va, 'section layout has a gap')
        cursor[s['group']] = va + size
    extents = sorted((int(s['address'], 16), int(s['address'], 16) + int(s['size'])) for s in secs)
    starts = [a for a, _ in extents]
    out = []
    for slot, target in records(relocs):
        k = bisect.bisect_right(starts, slot) - 1
        require(k >= 0 and slot + 8 <= extents[k][1], f'slot {slot:#x} outside a placed section')
        require(slot in dyn, f'no RELATIVE record for slot {slot:#x}')
        at, node_bytes = dyn[slot]
        ours = struct.pack('<QQq', slot, 8, target)
        require(ours == node_bytes, f'record for slot {slot:#x} differs')
        out.append((at, ours))
    predicted = {slot for slot, _ in records(relocs)}
    missing = [s for s in dyn if any(True for k in [bisect.bisect_right(starts, s) - 1]
                                     if k >= 0 and s < extents[k][1]) and s not in predicted]
    return out, missing


def windows(node, recs):
    runs = []
    for at, body in recs:
        if runs and runs[-1][0] + len(runs[-1][1]) == at:
            runs[-1][1].extend(body)
        else:
            runs.append((at, bytearray(body)))
    out, offset = [], 0
    for at, body in runs:
        out.append(dict(
            id=f'node115-rela-dyn-rocksdb-{at:x}', target='node115', component='foundation',
            dependency='native-libraries', section='.rela.dyn', address=at, size=len(body),
            target_body_sha256=sha(node.read('.rela.dyn', at, len(body))),
            source_kind='RELATIVE records computed from a GCC 13.3 RocksDB/Snappy source link, start of each data run from code operands',
            label=f'{len(body) // 24} RELATIVE records of RocksDB/Snappy vtables, type_info and data',
            boundary_basis='Consecutive complete Elf64_Rela records of one packed input-section run',
            evidence=PACKET + '/relocations.tsv', relocations=None,
            source=dict(path=PACKET + '/rela.bin', encoding='binary', offset=offset, length=len(body),
                        body_sha256=sha(bytes(body)))))
        offset += len(body)
    return out


def shard_text(rows):
    return '{"schema_version":1,"windows":[],"data_windows":[\n' + ',\n'.join(
        json.dumps(w, separators=(',', ':')) for w in rows) + '\n]}\n'


def index_text():
    doc = json.loads((ROOT / 'research/data-windows.json').read_text(encoding="utf-8"))
    if SHARD not in doc['shards']:
        doc['shards'].append(SHARD)
    for name in OUTPUTS:
        doc['evidence_sha256'][f'{PACKET}/{name}'] = sha((HERE / name).read_bytes())
    return json.dumps(doc, indent=2) + '\n'


def self_test(node):
    secs, relocs, dyn = rows_of('sections.tsv'), rows_of('relocations.tsv'), node.relative()

    def edit(rows, k, **new):
        return [dict(r, **new) if j == k else r for j, r in enumerate(rows)]
    mid = len(relocs) // 2
    r, s = relocs[mid], secs[len(secs) // 2]
    swapped = edit(edit(relocs, 0, target_address=relocs[1]['target_address']), 1,
                   target_address=relocs[0]['target_address'])
    require(relocs[0]['target_address'] != relocs[1]['target_address'], 'control rows are equal')
    cases = {
        'target address one byte later': (secs, edit(relocs, mid, target_address=f"{int(r['target_address'], 16) + 1:x}")),
        'slot offset eight bytes later': (secs, edit(relocs, mid, offset=str(int(r['offset']) + 8))),
        'two targets exchanged': (secs, swapped),
        'symbol addend changed': (secs, edit(relocs, mid, addend=str(int(r['addend']) + 16))),
        'section moved by its alignment': (edit(secs, len(secs) // 2,
                                               address=f"{int(s['address'], 16) + int(s['align']):x}"), relocs),
        'section size changed': (edit(secs, len(secs) // 2, size=str(int(s['size']) + 64)), relocs),
    }
    for name, (a, b) in cases.items():
        try:
            compare(node, a, b, dyn)
        except ValueError as error:
            print(f'rejected: {name}: {error}')
        else:
            raise ValueError(f'self-test: {name} was accepted')
    _, missing = compare(node, secs, relocs[:mid] + relocs[mid + 1:], dyn)
    require(len(missing) == len(compare(node, secs, relocs, dyn)[1]) + 1, 'self-test: dropped record not reported')
    print('rejected: dropped record: reported as missing')
    print('self-test passed: 7 corruptions rejected, uncorrupted control accepted')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--build', type=Path)
    ap.add_argument('--register', action='store_true', help='with --build: also write the shard and its pins')
    ap.add_argument('--check', action='store_true')
    ap.add_argument('--self-test', action='store_true')
    args = ap.parse_args()
    node = Node()
    if args.self_test:
        return self_test(node)
    report = build(node, args.build.resolve()) if args.build else None
    recs, missing = compare(node, rows_of('sections.tsv'), rows_of('relocations.tsv'))
    blob = b''.join(b for _, b in recs)
    rows = windows(node, recs)
    if args.build:
        (HERE / 'rela.bin').write_bytes(blob)
        report['records'] = dict(equal=len(recs), bytes=len(blob), windows=len(rows),
                                 relative_slots_not_predicted=[f'{s:#x}' for s in missing])
        (HERE / 'summary.json').write_text(json.dumps(report, indent=1) + '\n', encoding="utf-8")
        if args.register:
            (ROOT / SHARD).write_text(shard_text(rows), encoding="utf-8")
            (ROOT / 'research/data-windows.json').write_text(index_text(), encoding="utf-8")
        print(json.dumps(report, indent=1))
    else:
        require((HERE / 'rela.bin').read_bytes() == blob, 'rela.bin differs')
        require((ROOT / SHARD).read_text(encoding="utf-8") == shard_text(rows), 'shard differs')
        require(json.loads(index_text()) == json.loads((ROOT / 'research/data-windows.json').read_text(encoding="utf-8")),
                'data-windows.json shard list or pins differ')
        print(f'{len(recs)} records ({len(blob)} B) recomputed and equal to the node in {len(rows)} windows; '
              f'{len(missing)} RELATIVE slots of the run are not predicted')


if __name__ == '__main__':
    main()
