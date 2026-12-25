#!/usr/bin/env python3
"""Compare the predictions of forward.py with .rela.dyn of #115, register the equal ones that no other shard covers, and check.

  packet.py --generate DIR   predictions.tsv, rela.bin, summary.json and the shard, from the results in DIR
  packet.py --check          the committed files against the node, the registry and each other
  packet.py --self-test      --check, and corrupted records that must be refused
"""
import collections
import hashlib
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as unwind  # noqa: E402

PACKET = 'research/work-items/' + HERE.name
SHARD = 'research/data-windows/elf-data-11363-dec25-w1.json'
INDEX = 'research/data-windows.json'
HEADER = 'slot\ttarget\trule\tfunction\tfield\tharness\tcomponent\tdependency\tstate'
PINNED = ('predictions.tsv', 'rela.bin')
RULES = ('fn-only', 'fn-content', 'fn-operand', 'fn-near', 'ro1')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def load(path):
    return json.loads((ROOT / path).read_bytes())


class Node:
    def __init__(self):
        self.image = unwind.load_target()
        self.fdes, self.secs, self.data = self.image.fdes, self.image.secs, self.image.data
        s = self.secs['.rela.dyn']
        self.base, raw = s['address'], self.data[s['offset']:s['offset'] + s['size']]
        self.place, self.record = {}, {}
        for i in range(len(raw) // 24):
            slot = struct.unpack_from('<Q', raw, 24 * i)[0]
            self.place[slot], self.record[slot] = self.base + 24 * i, raw[24 * i:24 * i + 24]
        index = load(INDEX)
        rows = [w for w in index.get('data_windows', []) if w['section'] == '.rela.dyn']
        for shard in index['shards']:
            if shard != SHARD:
                rows += [w for w in load(shard).get('data_windows', []) if w['section'] == '.rela.dyn']
        self.taken = {a for w in rows for a in range(w['address'], w['address'] + w['size'], 24)}

    def owners(self):
        """Function -> (component, dependency) of its registered .text window."""
        index = load('research/byte-windows.json')
        rows = list(index.get('windows', []))
        for shard in index['shards']:
            rows += load(shard)['windows']
        return {w['start']: (w['component'], w.get('dependency')) for w in rows if w['target'] == 'node115'}

    def inside(self, name, address):
        s = self.secs[name]
        return s['address'] <= address < s['address'] + s['size']

    def check(self, slot, target, rule, function, field):
        """The code operand reaches the slot's table (or the .got slot itself), and the record is the predicted one."""
        what = f'record of slot {slot:#x}'
        unwind.require(function in self.fdes, f'{what}: no function at {function:#x}')
        size = self.fdes[function]['end'] - function
        unwind.require(0 < field <= size - 4, f'{what}: operand outside the function')
        to = function + field + 4 + struct.unpack_from('<i', self.image.body(function, size), field)[0]
        if rule.startswith('got-'):
            unwind.require(self.inside('.got', slot) and to == slot, f'{what}: the operand does not reach the .got slot')
        else:
            unwind.require(self.inside('.data.rel.ro', slot) and self.inside('.data.rel.ro', to) and abs(slot - to) < 4096,
                           f'{what}: the operand does not reach the table')
        rule = rule.removeprefix('got-')
        unwind.require(rule in RULES, f'{what}: unknown rule')
        unwind.require(self.inside('.rodata', target) if rule == 'ro1' else target in self.fdes, f'{what}: target')
        unwind.require(self.record.get(slot) == struct.pack('<QQq', slot, 8, target), f'{what}: differs from .rela.dyn')


def outputs(node, rows):
    """Generated files and window entries; consecutive records of one owner form one window."""
    kept = sorted((r for r in rows if r[8] == 'registered'), key=lambda r: node.place[r[0]])
    blob, spans = b'', []
    for r in kept:
        at, owner = node.place[r[0]], (r[6], r[7])
        if spans and spans[-1][0] + spans[-1][1] == at and spans[-1][3] == owner:
            spans[-1][1] += 24
        else:
            spans.append([at, 24, len(blob), owner])
        blob += struct.pack('<QQq', r[0], 8, r[1])
    entries = []
    for at, size, offset, (component, dependency) in spans:
        body = sha(blob[offset:offset + size])
        entries.append(dict(
            id=f'elf-data-11363-dec25-w1-rela-{at:x}', target='node115', component=component,
            **({'dependency': dependency} if dependency else {}), section='.rela.dyn', address=at, size=size,
            target_body_sha256=body, source_kind='R_X86_64_RELATIVE records predicted from offline rustc 1.95.0 objects and the '
            'code operands of #115; .rela.dyn is read only to compare',
            label=f'{size // 24} relative relocation record(s)', boundary_basis='Complete consecutive Elf64_Rela records',
            evidence=f'{PACKET}/predictions.tsv', relocations=None,
            source=dict(path=f'{PACKET}/rela.bin', encoding='binary', offset=offset, length=size, body_sha256=body)))
    lines = [HEADER] + ['\t'.join((f'{r[0]:x}', f'{r[1]:x}', r[2], f'{r[3]:x}', str(r[4]), str(r[5]), r[6], r[7] or '-', r[8]))
                        for r in rows]
    states = collections.Counter(f'{r[2]}/{r[8]}' for r in rows)
    summary = dict(target_sha256=unwind.SHA256, predictions=len(rows), registered_records=len(kept), bytes=len(blob),
                   windows=len(entries), states=dict(collections.Counter(r[8] for r in rows)), by_rule=dict(sorted(states.items())),
                   harnesses=sorted({r[5] for r in kept}))
    return {'predictions.tsv': ('\n'.join(lines) + '\n').encode(), 'rela.bin': blob,
            'summary.json': (json.dumps(summary, indent=1) + '\n').encode()}, entries


def shard_bytes(entries):
    return ('{"schema_version":1,"windows":[],"data_windows":[\n'
            + ',\n'.join(json.dumps(e, separators=(',', ':')) for e in entries) + '\n]}\n').encode()


def generate(folder):
    node = Node()
    owners, found = node.owners(), collections.defaultdict(dict)
    for path in sorted(Path(folder).glob('*.json'), key=lambda p: int(p.stem)):
        for slot, target, rule, function, field in json.loads(path.read_text()):
            found[slot].setdefault(target, (rule, function, field, int(path.stem)))
    rows = []
    for slot, targets in sorted(found.items()):
        for target, (rule, function, field, harness) in sorted(targets.items()):
            component, dependency = owners.get(function, (None, None))
            equal = node.record.get(slot) == struct.pack('<QQq', slot, 8, target)
            state = ('conflict' if len(targets) > 1 else 'wrong' if not equal else 'covered' if node.place[slot] in node.taken
                     else 'registered' if component else 'no-owner')
            rows.append((slot, target, rule, function, field, harness, component or '-', dependency, state))
    files, entries = outputs(node, rows)
    for name, value in files.items():
        (HERE / name).write_bytes(value)
    (ROOT / SHARD).write_bytes(shard_bytes(entries))
    index = json.loads((ROOT / INDEX).read_text())
    if SHARD not in index['shards']:
        index['shards'].append(SHARD)
    for name in PINNED:
        index['evidence_sha256'][f'{PACKET}/{name}'] = sha(files[name])
    (ROOT / INDEX).write_text(json.dumps(index, indent=2, ensure_ascii='\\u' in (ROOT / INDEX).read_text()) + '\n')
    print(files['summary.json'].decode())


def committed():
    rows = []
    for line in (HERE / 'predictions.tsv').read_text().splitlines()[1:]:
        v = line.split('\t')
        rows.append((int(v[0], 16), int(v[1], 16), v[2], int(v[3], 16), int(v[4]), int(v[5]), v[6],
                     None if v[7] == '-' else v[7], v[8]))
    return rows


def check(node):
    rows = committed()
    files, entries = outputs(node, rows)
    for name, value in files.items():
        unwind.require((HERE / name).read_bytes() == value, f'{name} differs from the predictions')
    unwind.require((ROOT / SHARD).read_bytes() == shard_bytes(entries), 'shard differs')
    index = load(INDEX)
    unwind.require(index['shards'].count(SHARD) == 1, 'shard is not registered once')
    for name in PINNED:
        unwind.require(index['evidence_sha256'][f'{PACKET}/{name}'] == sha(files[name]), f'{name}: pin')
    slots = [r[0] for r in rows if r[8] == 'registered']
    unwind.require(len(slots) == len(set(slots)), 'a slot is registered twice')
    for r in rows:
        if r[8] in ('registered', 'covered'):
            node.check(*r[:5])
        if r[8] == 'registered':
            unwind.require(node.place[r[0]] not in node.taken, f'slot {r[0]:#x}: another shard covers the record')
    return rows


def self_test(node, rows):
    good = next(r for r in rows if r[8] == 'registered')[:5]
    node.check(*good)
    slot, target, rule, function, field = good
    for name, bad in (('slot', (slot + 8, target, rule, function, field)), ('target', (slot, target + 1, rule, function, field)),
                      ('function', (slot, target, rule, function + 1, field)), ('operand', (slot, target, rule, function, field + 1)),
                      ('rule', (slot, target, 'guess', function, field))):
        try:
            node.check(*bad)
        except Exception as error:
            print(f'control ok: {name}: {error}')
        else:
            raise SystemExit(f'control FAILED: {name} accepted')


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--generate':
        generate(sys.argv[2])
    elif sys.argv[1:] in (['--check'], ['--self-test']):
        NODE = Node()
        ROWS = check(NODE)
        print(f'{sum(r[8] == "registered" for r in ROWS)} records equal .rela.dyn; {len(ROWS)} predictions checked')
        if sys.argv[1] == '--self-test':
            self_test(NODE, ROWS)
    else:
        raise SystemExit(__doc__)
