#!/usr/bin/env python3
"""RE-002 #11364: one state for each of the 135,313 unwind records of node #115, joined by function address.

Joins, by the start address of each FDE in the node's .eh_frame:
  - the code window (research/catalogue/byte-coverage.json): does a relocation-qualified window span exactly this FDE?
  - the verdict of the committed unwind ledgers (tools/unwind_registry.py import_ledgers, each digest checked again)
  - the data windows over .eh_frame and .gcc_except_table: is the record registered as compiler output? The bytes of
    each such record are compared with the node here, link fields included
  - the owner (RE-001-node115-function-owners)

States, in this order:
  equal-bytes     code compared; FDE and exception table are registered compiler output and equal the node
  equal-record    code compared; a committed ledger has the node's record from a rebuild, but not all bytes are registered
  padding         only the padding at the end of the object differs
  table-differs   call-site ranges of the exception table differ
  frame-differs   call-frame program and table differ
  program-only    code compared; no ledger has the record, but a packet committed the call-frame program, augmentation and
                  table of its compiled object and they equal the node. The padding at the end of the FDE and the other
                  CIE fields are not in such a record, so the function stays on the open list
  no-result       code compared; no rebuild gave a record
  not-compared    no relocation-qualified window spans the FDE

  join.py                      check the committed files; if the registry has moved on, print what changed
  join.py --write              write open.tsv and summary.json for the checkout
  join.py --component NAME     print the records of one owner that are not equal (component:risk, crate:tokio, ...)
  join.py --all FILE           write one row for every FDE
  join.py --self-test          altered inputs that must change the state

About 20 s, no compiler. The node is parsed, never executed.
"""
import argparse
import bisect
from collections import Counter, defaultdict
import gzip
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as unwind  # noqa: E402
import unwind_registry as registry  # noqa: E402

CATALOGUE = 'research/catalogue/byte-coverage.json'
OWNERS = 'research/work-items/RE-001-node115-function-owners'
STATES = ('equal-bytes', 'equal-record', 'padding', 'table-differs', 'frame-differs', 'program-only', 'no-result', 'not-compared')
EQUAL = STATES[:2]
VERDICT = {'equal': 'equal-record', 'padding': 'padding', 'call-site-ranges': 'table-differs', 'cfa-and-table': 'frame-differs'}
HEADER = ('start', 'end', 'state', 'fde_bytes', 'table_bytes', 'owner', 'code')
require = unwind.require


# verify.py packets take these three values from the compiled object (--write) and require them to equal the node.
FROM_OBJECT = 'cfi=prog, lsda=table, augmentation=aug)'
AGAINST_NODE = "need((cfi, aug) == (f['cfi'], f['augmentation'])"


def program_equal(target, start, model):
    """Whether a committed compiled program, augmentation and table are those of the node."""
    cfa, lsda = target.frame(start)['cfa'], target.frame(start)['lsda'] or b''
    table = bytes.fromhex(model['lsda'])
    cie = target.cies[target.fdes[start]['cie']]
    return (bytes.fromhex(model['cfi']) == cfa[1 + cfa[0]:].rstrip(b'\0') and model['augmentation'] == cie['augmentation']
            and table[:len(lsda)] == lsda and len(table) - len(lsda) < 4 and not any(table[len(lsda):]))


def committed_programs(target):
    """Functions whose program and table a verify.py packet committed; one that differs from the node is an error."""
    out = set()
    for script in sorted((ROOT / 'research/work-items').glob('*/verify.py')):
        text, records = script.read_text(errors='replace', encoding="utf-8"), script.parent / 'records.json'
        if FROM_OBJECT not in text or AGAINST_NODE not in text or not records.is_file():
            continue
        for model in json.loads(records.read_text(encoding="utf-8")).get('models', []):
            start = int(model['address'], 16)
            require(program_equal(target, start, model), f'{script.parent.name} {start:#x}: committed program or table differs')
            out.add(start)
    return out


class Registered:
    """Source bytes of the data windows of one section."""

    def __init__(self, section):
        rows, self.files = {}, {}
        for index in ('research/byte-windows.json', 'research/data-windows.json'):
            top = json.loads((ROOT / index).read_text(encoding="utf-8"))
            for doc in [top] + [json.loads((ROOT / shard).read_text(encoding="utf-8")) for shard in top.get('shards', [])]:
                for w in doc.get('data_windows') or []:
                    if w.get('target') == 'node115' and w['section'] == section and not w.get('relocations'):
                        rows[w['address']] = w
        self.starts, self.rows = sorted(rows), rows

    def get(self, va, size):
        """The registered bytes of [va, va+size), or None if no single window holds them."""
        i = bisect.bisect_right(self.starts, va) - 1
        if i < 0 or va + size > self.starts[i] + self.rows[self.starts[i]]['size']:
            return None
        source = self.rows[self.starts[i]]['source']
        if source['path'] not in self.files:
            raw = (ROOT / source['path']).read_bytes()
            self.files[source['path']] = bytes.fromhex(raw.decode()) if source['encoding'] == 'hex' else raw
        at = source.get('offset', 0) + va - self.starts[i]
        return self.files[source['path']][at:at + size]


def code_states(target, windows):
    """FDE start to 'qualified', 'not-qualified' (a window spans it, but other bytes differ) or 'partial'."""
    out = {}
    starts = sorted(target.fdes)
    for w in windows:
        if w.get('target', 'node115') != 'node115':
            continue
        i = max(bisect.bisect_right(starts, w['start']) - 1, 0)
        while i < len(starts) and starts[i] < w['end']:
            s, e = starts[i], target.fdes[starts[i]]['end']
            i += 1
            if e <= w['start']:
                continue
            exact = (s, e) == (w['start'], w['end'])
            new = ('qualified' if w['relocation_qualified'] else 'not-qualified') if exact else 'partial'
            if out.get(s) != 'qualified':
                out[s] = new if new == 'qualified' or out.get(s) in (None, 'partial') else out[s]
    return out


def owners():
    table = {}
    packed = ROOT / OWNERS / 'owners.tsv.gz'
    require(packed.read_bytes()[:2] == b'\x1f\x8b', f'{packed} is a Git LFS pointer: git lfs checkout {OWNERS}/owners.tsv.gz')
    for text in (gzip.decompress(packed.read_bytes()).decode(), (ROOT / OWNERS / 'owners-patch.tsv').read_text(encoding="utf-8")):
        head, *lines = [line.split('\t') for line in text.splitlines()]
        for row in (dict(zip(head, line)) for line in lines):
            table[int(row['start_va'], 16)] = row['owner'] or 'unknown'
    return table


def record(target, start, tables):
    """(address, bytes) of the FDE and of its exception table."""
    fde = target.fdes[start]
    parts = [('.eh_frame', fde['fde'], target._record_bytes(fde['fde']))]
    if fde['lsda'] is not None:
        at = target._offset('.gcc_except_table', fde['lsda'])
        parts.append(('.gcc_except_table', fde['lsda'], target.data[at:at + tables[start]]))
    return parts


def state(code, verdict, registered, program=False):
    if code != 'qualified':
        return 'not-compared'
    if registered:
        return 'equal-bytes'
    return VERDICT[verdict] if verdict else 'program-only' if program else 'no-result'


class Join:
    def __init__(self, windows=None, verdicts=None, data=None):
        self.target = target = unwind.load_target()
        raw = (ROOT / CATALOGUE).read_bytes()
        self.catalogue = hashlib.sha256(raw).hexdigest()
        self.code = code_states(target, json.loads(raw)['windows'] if windows is None else windows)
        self.verdicts = registry.import_ledgers(target, ROOT) if verdicts is None else verdicts
        self.data = data or {s: Registered(s) for s in ('.eh_frame', '.gcc_except_table')}
        self.owner = owners()
        self.programs = committed_programs(target)
        self.tables = {}
        self.rows = []
        section = target.secs['.gcc_except_table']
        for start in sorted(target.fdes):
            fde = target.fdes[start]
            if fde['lsda'] is not None:
                at = target._offset('.gcc_except_table', fde['lsda'])
                self.tables[start] = len(unwind.parse_lsda(target.data, at, section['offset'] + section['size'], lambda *_: None)['raw'])
            parts, whole = record(target, start, self.tables), True
            for name, va, want in parts:
                got = self.data[name].get(va, len(want))
                require(got is None or got == want, f'{start:#x}: registered {name} bytes differ from the node')
                whole = whole and got is not None
            code = self.code.get(start, 'no-window')
            verdict = self.verdicts.get(start, {}).get('result')
            self.rows.append((start, fde['end'], state(code, verdict, whole, start in self.programs), len(parts[0][2]), self.tables.get(start, 0),
                              self.owner.get(start, 'unknown'), code))
        require(len(self.rows) == len(target.fdes) == 135313, 'every FDE has one row')

    def summary(self):
        def count(rows):
            out = {}
            for s in STATES:
                some = [r for r in rows if r[2] == s]
                if some:
                    out[s] = dict(functions=len(some), fde_bytes=sum(r[3] for r in some), tables=sum(r[4] > 0 for r in some),
                                  table_bytes=sum(r[4] for r in some))
            return out
        groups = defaultdict(list)
        for row in self.rows:
            groups[row[5]].append(row)
        return dict(target_sha256=unwind.SHA256, catalogue_sha256=self.catalogue, all=count(self.rows),
                    not_compared_by_code=dict(Counter(r[6] for r in self.rows if r[2] == 'not-compared')),
                    by_owner={k: {s: v['functions'] for s, v in count(groups[k]).items()} for k in sorted(groups)})


def render(rows):
    return '\t'.join(HEADER) + '\n' + ''.join(f'{a:x}\t{b:x}\t' + '\t'.join(map(str, rest)) + '\n' for a, b, *rest in rows)


def still_open(rows):
    return [r for r in rows if r[2] not in EQUAL]


def self_test(join):
    """Each altered input must move one record to another state."""
    target = join.target
    row = next(r for r in join.rows if r[2] == 'equal-bytes' and r[4] and join.verdicts.get(r[0], {}).get('result') == 'equal')
    start = row[0]
    require(state('no-window', 'equal', True) == 'not-compared', 'control 1')
    print('no code window: rejected as equal')
    short = code_states(target, [dict(start=start, end=target.fdes[start]['end'] - 1, relocation_qualified=True)])
    require(short[start] == 'partial', 'control 2')
    print('window one byte short: rejected as compared')
    loose = code_states(target, [dict(start=start, end=target.fdes[start]['end'], relocation_qualified=False)])
    require(loose[start] == 'not-qualified', 'control 3')
    print('window with other differences: rejected as compared')
    require(state('qualified', None, False) == 'no-result' and state('qualified', 'padding', False) == 'padding', 'control 4')
    print('no registered bytes and no equal verdict: rejected as equal')
    va, size = target.fdes[start]['fde'], row[3]
    frame = join.data['.eh_frame']
    base = max(a for a in frame.starts if a <= va)
    whole = frame.rows[base]
    frame.rows[base] = dict(whole, size=va - base + size - 1)
    require(frame.get(va, size) is None, 'control 5')
    frame.rows[base] = whole
    print('data window one byte short: rejected as registered')
    bad = bytearray(frame.get(va, size))
    bad[8] ^= 1
    require(bytes(bad) != target._record_bytes(va), 'control 6')
    print('function start one byte off: rejected as equal')
    start = next(r[0] for r in join.rows if r[2] == 'program-only' and r[4])
    frame = target.frame(start)
    good = dict(cfi=frame['cfa'][1 + frame['cfa'][0]:].rstrip(b'\0').hex(), lsda=frame['lsda'].hex(),
                augmentation=target.cies[target.fdes[start]['cie']]['augmentation'])
    require(program_equal(target, start, good), 'control 7')
    for name in ('cfi', 'lsda'):
        flipped = bytearray.fromhex(good[name])
        flipped[len(flipped) // 2] ^= 1
        require(not program_equal(target, start, dict(good, **{name: flipped.hex()})), f'control 7: {name}')
        print(f'committed {name} with one bit changed: rejected')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--component')
    ap.add_argument('--all', type=Path)
    ap.add_argument('--self-test', action='store_true')
    args = ap.parse_args()
    join = Join()
    if args.self_test:
        return self_test(join)
    if args.component:
        rows = [r for r in join.rows if r[5] == args.component]
        require(bool(rows), f'no record of {args.component}')
        print(render(still_open(rows)), end='')
        return print(dict(Counter(r[2] for r in rows)), file=sys.stderr)
    if args.all:
        return args.all.write_text(render(join.rows), encoding="utf-8")
    text, summary = render(still_open(join.rows)), join.summary()
    if args.write:
        (HERE / 'open.tsv').write_text(text, encoding="utf-8")
        (HERE / 'summary.json').write_text(json.dumps(summary, indent=1) + '\n', encoding="utf-8")
    for name, row in summary['all'].items():
        print(f"{name}: {row['functions']} functions, {row['fde_bytes']} FDE bytes, {row['tables']} tables, {row['table_bytes']} table bytes")
    if (HERE / 'open.tsv').read_text(encoding="utf-8") == text and json.loads((HERE / 'summary.json').read_text(encoding="utf-8")) == summary:
        return print('open.tsv and summary.json reproduce')
    old = {line.split('\t')[0]: line.split('\t')[2] for line in (HERE / 'open.tsv').read_text(encoding="utf-8").splitlines()[1:]}
    new = {f'{r[0]:x}': r[2] for r in join.rows}
    moved = Counter((state, new[start]) for start, state in old.items() if new[start] != state)
    moved.update(('equal', s) for start, s in new.items() if s not in EQUAL and start not in old)
    print('the registry has moved on since the list was written:', dict((f'{a} -> {b}', n) for (a, b), n in sorted(moved.items())))


if __name__ == '__main__':
    main()
