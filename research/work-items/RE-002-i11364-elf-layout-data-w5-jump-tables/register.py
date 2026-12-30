#!/usr/bin/env python3
"""RE-002 #11364 elf-layout-data w5: .rodata jump-table windows from the compiled consumers of matched functions.

MIT. Input: the tables that extract.py kept from harness builds (work/jt-data/extract/, or W5_EXTRACT), plus this
packet's committed records.tsv. A record is one jump table: the case offsets of a compiled function's complete
.rodata input section of R_X86_64_PC32 cells against that function, the offset of the lea that addresses its first
cell, and the leas that address later cells. For the node consumer at start S (a registered .text window of the
compiled function's size that compares with no non-relocation difference), the table T is the address that the same
lea of the node consumer names (placement). The bytes are computed as the int32 cells S + case - T. They must equal
the node's bytes at T, and every inner lea of the node consumer must name T + its cell byte. The node's cells are
never copied.

A table that meets a data window of another shard, or another table of this packet, is left out. Each table is one
window. Imports are append-only: committed records keep their order and source offsets, new ones follow them.

  register.py              import: committed records plus new extracted ones; write placed.bin, records.tsv,
                           summary.json, the shard and its pins
  register.py --drop-taken  import as above, after dropping committed tables another shard now covers (merge race)
  register.py --check      recompute every committed table and the shard from the committed files
  register.py --self-test  corruption controls
"""
import argparse
from collections import Counter
import bisect
import hashlib
import json
import os
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as unwind  # noqa: E402

PACKET = 'research/work-items/' + HERE.name
SHARD = 'research/data-windows/elf-layout-data-w5-jump-tables.json'
EXTRACT = Path(os.environ.get('W5_EXTRACT', ROOT / 'work/jt-data/extract'))
HEADER = 'table\tcells\tconsumer\tconsumer_size\tlea_offset\tinner_leas\tcase_offsets\tsymbol\tharness'
LEAS = {bytes([rex, 0x8d, 0x05 | reg << 3]) for rex in (0x48, 0x4c) for reg in range(8)}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_json(path):
    return json.loads((ROOT / path).read_text(encoding="utf-8"))


class Context:
    """The node, the registered .text windows and the other shards' .rodata windows."""

    def __init__(self, target=None, texts=None, others=None):
        self.target = target or unwind.load_target()
        s = self.target.secs['.rodata']
        self.lo, self.hi = s['address'], s['address'] + s['size']
        self.texts = texts if texts is not None else text_windows()
        self.text_starts = sorted(self.texts)
        self.spans = spans = sorted(others if others is not None else other_rodata())
        self.starts, self.reach, top = [a for a, _ in spans], [], 0
        for _, b in spans:
            top = max(top, b)
            self.reach.append(top)

    def node(self, va, size):
        s = self.target.secs['.rodata']
        at = s['offset'] + va - s['address']
        return self.target.data[at:at + size]

    def in_text(self, va):
        """Whether va lies inside a matched .text window (a case of a compiled section may be code before the
        consumer's symbol, which the node places as the previous function's window)."""
        i = bisect.bisect_right(self.text_starts, va) - 1
        return i >= 0 and va < self.texts[self.text_starts[i]][0]

    def covered(self, lo, hi):
        i = bisect.bisect_left(self.starts, hi)
        return bool(i and self.reach[i - 1] > lo)


def text_windows():
    """Start -> (end, component, dependency) of node115 .text windows that compare with no non-relocation difference."""
    coverage = json.loads((ROOT / 'research/catalogue/byte-coverage.json').read_text(encoding="utf-8"))['windows']
    good = {w['id'] for w in coverage if w['target'] == 'node115' and w['relocation_qualified']
            and not w['non_relocation_difference_offsets']}
    index = read_json('research/byte-windows.json')
    rows = list(index.get('windows', []))
    for shard in index.get('shards', []):
        rows += read_json(shard)['windows']
    sys.path.insert(0, str(ROOT / 'research/work-items/RE-001-node115-four-list-owner-moves'))
    from owner_moves import before  # the owners of the day these records were made
    return {w['start']: (w['end'], w['component'], w.get('dependency')) for w in before(rows)
            if w['target'] == 'node115' and w['id'] in good}


def other_rodata():
    index = read_json('research/data-windows.json')
    rows = list(index.get('data_windows', []))
    for shard in index.get('shards', []):
        if shard != SHARD:
            rows += read_json(shard).get('data_windows', [])
    return [(w['address'], w['address'] + w['size']) for w in rows
            if w.get('target') == 'node115' and w.get('section') == '.rodata']


def cells(row):
    return struct.pack(f'<{len(row["case_offsets"])}i', *[row['consumer'] + a - row['table'] for a in row['case_offsets']])


def verify(row, ctx):
    """The computed cells of a record, or the reason it is left out."""
    start, size = row['consumer'], row['consumer_size']
    window = ctx.texts.get(start)
    if window is None or window[0] - start != size:
        return 'consumer is not a matched .text window of the compiled size'
    if row['cells'] != len(row['case_offsets']):
        return 'case list is not the compiled section of that many cells'
    if not row['case_offsets'] or any(not ctx.in_text(start + a) for a in row['case_offsets']):
        return 'case target outside every matched .text window'
    code = ctx.target.body(start, size)
    lea = row['lea_offset']
    if not (0 <= lea <= size - 7 and code[lea:lea + 3] in LEAS):
        return 'no rip-relative lea at the recorded offset'
    if start + lea + 7 + struct.unpack_from('<i', code, lea + 3)[0] != row['table']:
        return 'the consumer lea names another table'
    for off, cell in row['inner_leas']:
        if not (0 <= off <= size - 7 and code[off:off + 3] in LEAS) or \
                start + off + 7 + struct.unpack_from('<i', code, off + 3)[0] != row['table'] + cell:
            return 'an inner lea names another cell'
    n = 4 * len(row['case_offsets'])
    if not (ctx.lo <= row['table'] and row['table'] + n <= ctx.hi):
        return 'table outside .rodata'
    blob = cells(row)
    if blob != ctx.node(row['table'], n):
        return 'cells differ from the node'
    if ctx.covered(row['table'], row['table'] + n):
        return 'meets a data window of another shard'
    return blob


def parse(line):
    t, n, c, size, lea, inner, arms, symbol, harness = line.split('\t')
    return dict(table=int(t, 16), consumer=int(c, 16), consumer_size=int(size), lea_offset=int(lea),
                inner_leas=json.loads(inner), case_offsets=json.loads(arms), symbol=symbol, harness=harness,
                cells=int(n))


def line(row):
    return '\t'.join((f'{row["table"]:x}', str(len(row['case_offsets'])), f'{row["consumer"]:x}',
                      str(row['consumer_size']), str(row['lea_offset']),
                      json.dumps(row['inner_leas'], separators=(',', ':')),
                      json.dumps(row['case_offsets'], separators=(',', ':')), row['symbol'], row['harness']))


def committed():
    path = HERE / 'records.tsv'
    if not path.exists():
        return []
    return [parse(x) for x in path.read_text(encoding="utf-8").splitlines()[1:]]


def extracted():
    out = []
    for path in sorted(EXTRACT.glob('*.json')):
        doc = json.loads(path.read_text(encoding="utf-8"))
        for rec in doc['records']:
            for t in rec['tables']:
                out.append(dict(table=t['table'], consumer=rec['start'], consumer_size=rec['size'],
                                cells=len(t['case_offsets']), lea_offset=t['lea_offset'], inner_leas=t['inner_leas'], case_offsets=t['case_offsets'],
                                symbol=rec['symbol'], harness=doc['harness']))
    return out


def select(rows, ctx, skipped):
    """Rows in order whose cells verify, with no two tables meeting."""
    kept, taken = [], []
    for row in rows:
        got = verify(row, ctx)
        if isinstance(got, str):
            skipped[got] += 1
            continue
        lo, hi = row['table'], row['table'] + len(got)
        i = bisect.bisect_left(taken, (hi,))
        if i and taken[i - 1][1] > lo:
            skipped['meets another table of this packet'] += 1
            continue
        bisect.insort(taken, (lo, hi))
        kept.append((row, got))
    return kept


def build(kept, ctx):
    """placed.bin, records.tsv, summary.json and the shard text for kept rows."""
    blob, lines, windows = bytearray(), [HEADER], []
    owners = Counter()
    for row, got in kept:
        _, component, dependency = ctx.texts[row['consumer']]
        owners[component] += len(got)
        lines.append(line(row))
        w = dict(id=f'node115-elf-layout-w5-jt-{row["table"]:x}', target='node115', component=component,
                 section='.rodata', address=row['table'], size=len(got), target_body_sha256=sha(got),
                 source_kind='rustc 1.95.0 object jump table (PC32 cells against the consumer), placed at #115 VAs',
                 label=f'jump table of {row["consumer"]:#x} ({len(row["case_offsets"])} cases)',
                 boundary_basis='Complete relocatable .rodata input section of the compiled consumer',
                 evidence=f'{PACKET}/records.tsv', relocations=None,
                 source=dict(path=f'{PACKET}/placed.bin', encoding='binary', offset=len(blob), length=len(got),
                             body_sha256=sha(got)))
        if dependency:
            w['dependency'] = dependency
        windows.append(json.dumps(w, separators=(',', ':')))
        blob += got
    shard = '{"schema_version":1,"windows":[],"data_windows":[\n' + ',\n'.join(windows) + '\n]}\n'
    summary = dict(target_sha256='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301',
                   tables=len(kept), bytes=len(blob), consumers=len({r['consumer'] for r, _ in kept}),
                   bytes_by_component=dict(sorted(owners.items())))
    return dict(placed=bytes(blob), records='\n'.join(lines) + '\n', summary=json.dumps(summary, indent=1) + '\n',
                shard=shard)


def pins(files):
    index_path = ROOT / 'research/data-windows.json'
    index = json.loads(index_path.read_text(encoding="utf-8"))
    if SHARD not in index['shards']:
        index['shards'].append(SHARD)
    for name in ('placed.bin', 'records.tsv'):
        index['evidence_sha256'][f'{PACKET}/{name}'] = sha(files[name])
    return index


def write(out):
    files = {'placed.bin': out['placed'], 'records.tsv': out['records'].encode(), 'summary.json': out['summary'].encode()}
    for name, data in files.items():
        (HERE / name).write_bytes(data)
    (ROOT / SHARD).write_text(out['shard'], encoding="utf-8")
    index = pins(files)
    (ROOT / 'research/data-windows.json').write_text(json.dumps(index, indent=2) + '\n', encoding="utf-8")


def do_import(drop_taken=False):
    ctx, skipped = Context(), Counter()
    old = committed()
    if drop_taken:  # a table another shard registered first (a merge race): drop it from this packet
        taken = [r for r in old if verify(r, ctx) == 'meets a data window of another shard']
        old = [r for r in old if r not in taken]
        print(f'dropped {len(taken)} committed tables now covered by another shard')
    seen = {(r['table'], r['consumer']) for r in old}
    new = [r for r in extracted() if (r['table'], r['consumer']) not in seen]
    kept_old = select(old, ctx, skipped)
    if len(kept_old) != len(old):
        raise SystemExit(f'committed records no longer verify: {dict(skipped)}')
    kept = select(old + new, ctx, skipped)
    out = build(kept, ctx)
    write(out)
    print(f'{len(kept)} tables ({len(kept) - len(old)} new), {len(out["placed"])} B; left out: {dict(skipped)}')


def check():
    ctx, skipped = Context(), Counter()
    rows = committed()
    kept = select(rows, ctx, skipped)
    if len(kept) != len(rows):
        raise SystemExit(f'committed records do not verify: {dict(skipped)}')
    out = build(kept, ctx)
    files = {'placed.bin': out['placed'], 'records.tsv': out['records'].encode(), 'summary.json': out['summary'].encode()}
    for name, data in files.items():
        if (HERE / name).read_bytes() != data:
            raise SystemExit(f'{name} does not reproduce')
    if (ROOT / SHARD).read_text(encoding="utf-8") != out['shard']:
        raise SystemExit('shard does not reproduce')
    index = json.loads((ROOT / 'research/data-windows.json').read_text(encoding="utf-8"))
    if SHARD not in index['shards'] or any(index['evidence_sha256'].get(f'{PACKET}/{n}') != sha(files[n])
                                           for n in ('placed.bin', 'records.tsv')):
        raise SystemExit('pins in research/data-windows.json do not match')
    print(f'{len(kept)} committed tables ({len(out["placed"])} B) verified against the node; '
          'files, shard and pins reproduce')


def self_test():
    ctx = Context()
    rows = committed()
    if not rows:
        raise SystemExit('no committed records')
    row = max(rows[:200], key=lambda r: (len(r['inner_leas']) > 0, len(r['case_offsets'])))
    if isinstance(verify(row, ctx), str):
        raise SystemExit('control record does not verify')
    print('accepted: uncorrupted control')

    def changed(**kw):
        r = json.loads(json.dumps(row))
        r.update(kw)
        return r

    arms = list(row['case_offsets'])
    arms[len(arms) // 2] += 1 if arms[len(arms) // 2] + 1 < row['consumer_size'] else -1
    cases = [
        ('case offset moved by one byte', changed(case_offsets=arms), ctx),
        ('one case dropped', changed(case_offsets=row['case_offsets'][:-1]), ctx),
        ('table placed 4 bytes later', changed(table=row['table'] + 4), ctx),
        ('lea offset moved', changed(lea_offset=row['lea_offset'] + 1), ctx),
        ('consumer one byte longer', changed(consumer_size=row['consumer_size'] + 1), ctx),
        ('consumer of another function', changed(consumer=next(s for s in sorted(ctx.texts) if s != row['consumer']
                                                               and ctx.texts[s][0] - s == row['consumer_size']
                                                               ) if any(s != row['consumer'] and ctx.texts[s][0] - s ==
                                                                        row['consumer_size'] for s in ctx.texts)
                                                 else row['consumer'] + 16), ctx),
        ('consumer .text window gone', row, Context(ctx.target, {k: v for k, v in ctx.texts.items() if k != row['consumer']},
                                                    ctx.spans)),
        ('table covered by another shard', row, Context(ctx.target, ctx.texts, [(row['table'], row['table'] + 4)])),
    ]
    if row['inner_leas']:
        inner = [list(x) for x in row['inner_leas']]
        inner[0][1] += 4
        cases.append(('inner lea names another cell', changed(inner_leas=inner), ctx))
    bad = 0
    for name, r, c in cases:
        got = verify(r, c)
        if isinstance(got, str):
            print(f'rejected: {name}: {got}')
        else:
            bad += 1
            print(f'ACCEPTED: {name}')
    # overlap between two tables of this packet
    skipped = Counter()
    if len(select([row, row], ctx, skipped)) != 1 or not skipped['meets another table of this packet']:
        bad += 1
        print('ACCEPTED: the same table twice')
    else:
        print('rejected: the same table twice: meets another table of this packet')
    if bad:
        raise SystemExit(f'{bad} corruptions accepted')
    print('corruptions rejected, uncorrupted control accepted')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--check', action='store_true')
    ap.add_argument('--self-test', action='store_true')
    ap.add_argument('--drop-taken', action='store_true',
                    help='import, first dropping committed tables that another shard now covers')
    args = ap.parse_args()
    if args.check:
        check()
    elif args.self_test:
        self_test()
    else:
        do_import(args.drop_taken)


if __name__ == '__main__':
    main()
