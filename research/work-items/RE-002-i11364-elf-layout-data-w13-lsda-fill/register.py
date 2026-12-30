#!/usr/bin/env python3
"""RE-002 #11364 elf-layout-data w13: the zero fill that ends each Rust exception table section.

MIT. rustc 1.95.0 puts each function's exception table in its own `.gcc_except_table.<fn>` section,
aligned to 4, and LLVM ends that section with `.p2align 2, 0x0`. Every Rust table therefore
ends with 0 to 3 zero bytes up to a multiple of four. This is the rule that
RE-002-node115-unwind-data-windows/register.py (rust_table) and the w1 packet (with_end) apply
to their own tables. Other registrars put Rust tables into their shards without these bytes.
This packet registers the fill after those tables, and nothing else:

  1. the FDE is placed by the node's .eh_frame record list. Its bytes must lie whole in
     registered .eh_frame windows of other shards, and its CIE pointer and LSDA pointer are
     decoded from those windows' source bytes. The CIE must be the node CIE whose personality
     slot the node's dynamic relocations bind to rust_eh_personality;
  2. the table is parsed (tools/unwind_compare_115.parse_lsda) from the source bytes of the
     registered .gcc_except_table windows of other shards. All of its bytes [L, E) must be
     registered;
  3. the fill is [E, R) with R = E rounded up to 4, E not already a multiple of 4. R must not
     pass the next table that a node FDE names, and no other shard may hold [E, R);
  4. the fill is generated as zero bytes and must equal the node's bytes;
  5. the function's .text window is registered with the node FDE's extent (owner).

The node is read only to compare and to place records (FDE list, section bounds, relocation
names), never copied.

  register.py              import: fill.bin, records.tsv, summary.json, shard and pins
  register.py --check      verify every committed fill against the node and the registry again
  register.py --self-test  corruption controls
"""
import argparse
import bisect
import csv
from collections import Counter, defaultdict
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location(
    'unwind_register', ROOT / 'research/work-items/RE-002-node115-unwind-data-windows/register.py')
R = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(R)
unwind = R.unwind

PACKET = 'research/work-items/' + HERE.name
SHARD = 'research/data-windows/elf-layout-data-w13-lsda-fill.json'
SECTION = '.gcc_except_table'
HEADER = 'address\tbytes\ttable\tfunction'


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Registered:
    """Source bytes of the node115 windows of other shards in one section, with a mask of what is held."""

    def __init__(self, target, section, docs):
        s = target.secs[section]
        self.base, self.size = s['address'], s['size']
        self.image, self.mask = bytearray(self.size), bytearray(self.size)
        cache, rows = {}, []
        for doc in docs:
            for w in doc.get('data_windows') or []:
                if w.get('target') != 'node115' or w.get('section') != section:
                    continue
                rows.append((w['address'], w['address'] + w['size']))
                src = w.get('source') or {}
                if src.get('encoding') != 'binary' or w.get('relocations'):
                    continue
                if src['path'] not in cache:
                    cache[src['path']] = (ROOT / src['path']).read_bytes()
                blob = cache[src['path']][src['offset']:src['offset'] + src['length']]
                if len(blob) != w['size'] or sha(blob) != w['target_body_sha256']:
                    continue
                at = w['address'] - self.base
                self.image[at:at + len(blob)] = blob
                self.mask[at:at + len(blob)] = b'\1' * len(blob)
        rows.sort()
        top, self.starts, self.reach = 0, [a for a, _ in rows], []
        for _, b in rows:
            top = max(top, b)
            self.reach.append(top)

    def held(self, va, end):
        at, to = va - self.base, end - self.base
        return 0 <= at <= to <= self.size and all(self.mask[at:to])

    def taken(self, va, end):
        return R.overlaps((self.starts, self.reach), va, end)


def other_docs():
    index = json.loads((ROOT / 'research/data-windows.json').read_text(encoding="utf-8"))
    return [index] + [json.loads((ROOT / s).read_text(encoding="utf-8")) for s in index.get('shards', []) if s != SHARD]


class Context:
    def __init__(self, docs=None):
        self.target = target = unwind.load_target()
        docs = other_docs() if docs is None else docs
        self.tables = Registered(target, SECTION, docs)
        self.frames = Registered(target, '.eh_frame', docs)
        self.windows = R.text_windows()
        rust = [va for va, c in target.cies.items()
                if c['personality_slot'] and unwind.plain(target.slots[c['personality_slot']]) == 'rust_eh_personality']
        unwind.require(len(rust) == 1, 'one Rust personality CIE')
        self.rust_cie = rust[0]
        self.lsdas = sorted({f['lsda'] for f in target.fdes.values() if f['lsda']})
        s = target.secs[SECTION]
        self.end = s['address'] + s['size']

    def node(self, va, size):
        s = self.target.secs[SECTION]
        at = s['offset'] + va - s['address']
        return self.target.data[at:at + size]

    def decoded_fde(self, node):
        """(cie, lsda) from the registered .eh_frame source bytes of this node FDE, or None."""
        f, va = self.frames, node['fde']
        if not f.held(va, va + 8):
            return None
        at = va - f.base
        length, cie_ptr = struct.unpack_from('<Ii', f.image, at)
        if not f.held(va, va + 4 + length) or cie_ptr == 0:
            return None
        aug, pos = unwind.uleb(f.image, at + 16, at + 4 + length)
        if aug != 4:
            return None
        lsda = f.base + pos + struct.unpack_from('<i', f.image, pos)[0]
        return va + 4 - cie_ptr, lsda


def candidates(ctx):
    """(fill va, size, table va, function) for every Rust table whose end is not a multiple of 4."""
    out = []
    for start, node in sorted(ctx.target.fdes.items()):
        if node['lsda'] and node['cie'] == ctx.rust_cie:
            out.append(row_for(ctx, start))
    return [r for r in out if r]


def table_end(ctx, va):
    t = ctx.tables
    try:
        parsed = unwind.parse_lsda(t.image, va - t.base, t.size, lambda *a: None)
    except (ValueError, IndexError, struct.error):
        return None
    return va + len(parsed['raw'])


def row_for(ctx, start):
    node = ctx.target.fdes[start]
    end = table_end(ctx, node['lsda'])
    if end is None or end % 4 == 0:
        return None
    return (end, -end % 4, node['lsda'], start)


def verify(row, ctx):
    """The (component, dependency) owner of a fill row, or the reason it is left out."""
    va, size, table, start = row
    node = ctx.target.fdes.get(start)
    if node is None or node['lsda'] != table:
        return 'no node FDE names this table'
    decoded = ctx.decoded_fde(node)
    if decoded is None:
        return 'FDE not held whole by registered .eh_frame windows'
    if decoded != (node['cie'], node['lsda']):
        return 'registered FDE bytes name another CIE or table'
    if node['cie'] != ctx.rust_cie:
        return 'not a rust_eh_personality table'
    if not ctx.tables.held(table, va):
        return 'table bytes not all registered'
    if table_end(ctx, table) != va:
        return 'fill does not start at the parsed table end'
    if size <= 0 or (va + size) % 4 or size != -va % 4:
        return 'fill does not end at the next multiple of four'
    i = bisect.bisect_right(ctx.lsdas, table)
    if va + size > (ctx.lsdas[i] if i < len(ctx.lsdas) else ctx.end):
        return 'fill passes the next table'
    if ctx.tables.taken(va, va + size):
        return 'overlaps a data window of another shard'
    if bytes(size) != ctx.node(va, size):
        return 'fill differs from the node'
    text = ctx.windows.get(start)
    if not text or text[0] != node['end']:
        return 'function .text window not registered with the FDE extent'
    return text[1:]


def recorded_owners(ctx, rows):
    """Give each function the owner its committed fill has, where a recorded later move explains the difference."""
    fills = {w['address']: w for w in json.loads((ROOT / SHARD).read_text(encoding="utf-8"))['data_windows']}
    before = defaultdict(set)
    with (HERE.parent / 'RE-001-node115-function-owners/moved-windows.tsv').open() as moves:
        for move in csv.DictReader(moves, delimiter='\t'):
            before[int(move['start_va'], 16)].add((move['old_component'], move['old_dependency'] or None))
    for va, _, _, start in rows:
        owner = fills[va]['component'], fills[va].get('dependency')
        if start in ctx.windows and owner in before[start]:
            ctx.windows[start] = (ctx.windows[start][0], *owner)


def build(ctx, rows):
    kept, left_out = [], Counter()
    for row in rows:
        owner = verify(row, ctx)
        if isinstance(owner, str):
            left_out[owner] += 1
        else:
            kept.append((row, owner))
    kept.sort()
    entries, offset = [], 0
    for (va, size, table, start), (component, dependency) in kept:
        entries.append(dict(
            id=f'node115-elf-layout-w13-fill-{va:x}', target='node115', component=component,
            **({'dependency': dependency} if dependency else {}), section=SECTION, address=va, size=size,
            target_body_sha256=sha(bytes(size)),
            source_kind='rustc 1.95.0 exception table section end: .p2align 2, 0x0 (zero fill rule)',
            label=f'zero fill after the exception table at {table:#x} of function {start:#x}',
            boundary_basis='Parsed end of a registered Rust exception table to the next multiple of four',
            evidence=f'{PACKET}/records.tsv', relocations=None,
            source=dict(path=f'{PACKET}/fill.bin', encoding='binary', offset=offset, length=size,
                        body_sha256=sha(bytes(size)))))
        offset += size
    total = sum(r[1] for r, _ in kept)
    summary = dict(
        target_sha256=unwind.SHA256, section=SECTION, section_bytes=ctx.target.secs[SECTION]['size'],
        rust_cie=hex(ctx.rust_cie), input_rows=len(rows), fills=len(kept), windows=len(entries), bytes=total,
        sizes=dict(sorted(Counter(r[1] for r, _ in kept).items())),
        left_out=dict(sorted(left_out.items())),
        owners=dict(Counter(f'{o[0]}/{o[1] or "-"}' for _, o in kept).most_common()))
    lines = [HEADER] + [f'{va:x}\t{size}\t{table:x}\t{start:x}' for (va, size, table, start), _ in kept]
    files = {'fill.bin': bytes(total),
             'records.tsv': ('\n'.join(lines) + '\n').encode(),
             'summary.json': (json.dumps(summary, indent=1) + '\n').encode()}
    return files, R.compact(dict(data_windows=entries))


def read_committed():
    out = []
    for line in (HERE / 'records.tsv').read_text(encoding="utf-8").splitlines()[1:]:
        va, size, table, start = line.split('\t')
        out.append((int(va, 16), int(size), int(table, 16), int(start, 16)))
    return out


def index_doc():
    doc = json.loads((ROOT / 'research/data-windows.json').read_text(encoding="utf-8"))
    if SHARD not in doc['shards']:
        doc['shards'].append(SHARD)
    for name in ('records.tsv', 'fill.bin'):
        doc['evidence_sha256'][f'{PACKET}/{name}'] = sha((HERE / name).read_bytes())
    return json.dumps(doc, indent=2) + '\n'


def self_test(ctx, rows):
    plain = next(r for r in rows if not isinstance(verify(r, ctx), str))
    va, size, table, start = plain
    gxx = next(s for s, f in sorted(ctx.target.fdes.items()) if f['lsda'] and f['cie'] != ctx.rust_cie)
    saved = bytes(ctx.node(va, size))
    s = ctx.target.secs[SECTION]
    at = s['offset'] + va - s['address']
    cases = {
        'fill one byte earlier (last table byte claimed)': (va - 1, size + 1, table, start),
        'fill one byte longer': (va, size + 1, table, start),
        'fill placed 4 bytes later': (va + 4, size, table, start),
        'table of a __gxx_personality_v0 FDE': (va, size, ctx.target.fdes[gxx]['lsda'], gxx),
    }
    for name, row in cases.items():
        result = verify(row, ctx)
        unwind.require(isinstance(result, str), f'self-test: {name} was accepted')
        print(f'rejected: {name}: {result}')
    # Node byte changed: the generated zeros no longer equal the node.
    data = bytearray(ctx.target.data)
    data[at] ^= 1
    real = ctx.target.data
    ctx.target.data = bytes(data)
    try:
        result = verify(plain, ctx)
    finally:
        ctx.target.data = real
    unwind.require(isinstance(result, str), 'self-test: changed node byte was accepted')
    print(f'rejected: node fill byte changed: {result}')
    # Table bytes no longer registered: drop the mask under the table's first byte.
    t = ctx.tables
    t.mask[table - t.base] = 0
    try:
        result = verify(plain, ctx)
    finally:
        t.mask[table - t.base] = 1
    unwind.require(isinstance(result, str), 'self-test: unregistered table was accepted')
    print(f'rejected: table window gone: {result}')
    unwind.require(ctx.node(va, size) == saved and not isinstance(verify(plain, ctx), str),
                   'self-test: control row rejected')
    print('self-test passed: 6 corruptions rejected, uncorrupted control accepted')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--check', action='store_true')
    ap.add_argument('--self-test', action='store_true')
    args = ap.parse_args()
    ctx = Context()
    if args.self_test:
        self_test(ctx, read_committed())
        return
    if args.check:
        rows = read_committed()
        recorded_owners(ctx, rows)
        files, shard = build(ctx, rows)
        summary = json.loads(files['summary.json'])
        unwind.require(summary['fills'] == len(rows) and not summary['left_out'],
                       f'committed fills no longer all reproduce: {summary["left_out"]}')
        for name, blob in files.items():
            if name != 'summary.json':  # input_rows and left_out describe the import's candidate set
                unwind.require((HERE / name).read_bytes() == blob, f'{name} differs')
        committed = json.loads((HERE / 'summary.json').read_text(encoding="utf-8"))
        unwind.require(all(committed[k] == summary[k] for k in ('fills', 'windows', 'bytes', 'sizes', 'owners')),
                       'summary.json counts differ')
        unwind.require((ROOT / SHARD).read_text(encoding="utf-8") == shard, f'{SHARD} differs')
        unwind.require(json.loads(index_doc()) == json.loads((ROOT / 'research/data-windows.json').read_text(encoding="utf-8")),
                       'research/data-windows.json shard list or pins differ')
        print(f'{len(rows)} committed fills verified against the node; files, shard and pins reproduce')
        return
    files, shard = build(ctx, candidates(ctx))
    for name, blob in files.items():
        (HERE / name).write_bytes(blob)
    (ROOT / SHARD).write_text(shard, encoding="utf-8")
    (ROOT / 'research/data-windows.json').write_text(index_doc(), encoding="utf-8")
    print(files['summary.json'].decode(), end='')


if __name__ == '__main__':
    main()
