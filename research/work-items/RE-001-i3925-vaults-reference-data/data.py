"""Two data objects that vaults functions of node #115 reach and that no data window covered (issue #3925).

  data.py                     recheck compiled.bin and records.json against #115 and the registry, then the controls
  data.py --probe DIR         compile probe.rs into DIR and require the same bytes
  data.py --probe DIR --write rewrite compiled.bin, records.json and the data-window shard

  constant  a string of probe.rs; its length is a length the consumer loads near it
  record    a &str record of probe.rs; its pointer slot is a R_X86_64_RELATIVE word of the node, whose addend must
            hold the compiled text
Both are compiled by rustc 1.95.0 and compared without a mask. The node is read as data and never run.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))

_spec = importlib.util.spec_from_file_location(
    'node115_rust_literal_replay', HERE.with_name('RE-001-node115-rust-literal-rodata') / 'replay.py')
sys.path.insert(0, str(HERE.with_name('RE-001-node115-rust-literal-rodata')))
lit = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lit)
objects, scan = lit.objects, lit.scan

REL = HERE.relative_to(ROOT).as_posix()
SHARD = 'research/data-windows/fp-vaults-reference-data.json'
PREFIX = 'node115-vaults-reference-'
CONSTANTS = {0x7d08e0: 'T_ENUM_SPOT_MODE'}  # #115 address -> symbol of probe.rs
RECORDS = {0x647b398: 'R_OWNERSHIP_2'}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Node:
    def __init__(self):
        self.node = scan.Node()
        self.rel = self.node.relocations()
        self.frames = {r['start']: r['end'] for r in lit.fde_extents(self.node.data)[1] if r['section'] == '.text'}
        rows = [l.split('\t') for l in (HERE.with_name('RE-001-i3925-vaults-function-inventory') / 'inventory.tsv').read_text().splitlines()]
        self.own = {int(r[0], 16): int(r[1], 16) for r in rows[1:] if r[rows[0].index('owner')] == 'vaults'}
        cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        cs.detail = True
        self.uses = {}
        for f, end in self.own.items():
            code = list(cs.disasm(self.node.read(f, end - f), f))
            for k, i in enumerate(code):
                for op in i.operands:
                    if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                        self.uses.setdefault(i.address + i.size + op.mem.disp, []).append((f, i, code[max(0, k - 12):k + 13]))

    def read(self, a, n):
        return self.node.read(a, n)

    def consumer(self, a, n, text):
        """First vaults instruction that names a. A string's length must be an immediate loaded beside one of its uses."""
        uses = self.uses.get(a)
        need(uses, f'{a:#x}: no vaults function names it')
        if text:
            sized = [u for u in uses if any(op.type == capstone.x86.X86_OP_IMM and op.imm in (n,) for i in u[2] for op in i.operands)
                     or u[1].mnemonic == 'mov']
            need(sized, f'{a:#x}: no use names the length {n}')
            uses = sized
        return uses[0]


def section_of(obj, name):
    hit = [s for s in obj.syms if s[0] == name and 0 < s[3] < len(obj.secs)]
    need(len(hit) == 1, f'{name}: {len(hit)} symbols')
    return hit[0][3], hit[0][4], hit[0][5]


def from_probe(folder, node):
    """{address: (kind, symbol, bytes, slots)} of the constants and records, from the object of probe.rs."""
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / 'probe.o'
    subprocess.run(['rustc', '+1.95.0', '--edition=2024', '-O', '-Coverflow-checks=yes', '--emit=obj', '-o', str(path),
                    str(HERE / 'probe.rs')], check=True)
    obj, = objects.load([path])
    out = {}
    for a, name in CONSTANTS.items():
        sec, value, size = section_of(obj, name)
        need(not obj.rela(sec), f'{name}: relocations')
        body = obj.body(sec)[value:value + size]
        out[a] = 'constant', name, body, []
    for a, name in RECORDS.items():
        sec, value, size = section_of(obj, name)
        body, slots = obj.body(sec)[value:value + size], []
        for off, kind, s, add in obj.rela(sec):
            need(kind == 1, f'{name}: slot type')
            to = obj.syms[s]
            text = obj.body(to[3])[to[4] + add:][:struct.unpack_from('<Q', body, 8)[0]]
            slots.append((off - value, text.decode()))
        out[a] = 'record', name, body, slots
    return out


def records_of(node, objs):
    rows, data = [], bytearray()
    for a, (kind, name, body, slots) in sorted(objs.items()):
        n = len(body)
        f, insn, _ = node.consumer(a, n, name.startswith('T_'))
        row = dict(address=hex(a), size=n, kind=kind, symbol=name, offset=len(data), sha256=sha(body), section=node.node.section(a),
                   consumer=hex(f), instruction=hex(insn.address), operand=insn.op_str)
        if kind == 'record':
            row['relocations'] = [dict(offset=o, width=8, kind=8, addend=node.rel[a + o][2]) for o, _ in slots]
            row['slots'] = [t for _, t in slots]
        rows.append(row)
        data += body
    return rows, bytes(data)


def check(node, rows, data):
    need({int(r['address'], 16) for r in rows} == {*CONSTANTS, *RECORDS} and len(rows) == len({r['address'] for r in rows}), 'set')
    spans, end = [], 0
    for r in rows:
        a, n = int(r['address'], 16), r['size']
        body = data[r['offset']:r['offset'] + n]
        need(r['offset'] == end and len(body) == n > 0 and sha(body) == r['sha256'], f"{r['address']}: stored bytes")
        end += n
        need(body == node.read(a, n), f"{r['address']}: differs from the node")
        f, insn, _ = node.consumer(a, n, r['symbol'].startswith('T_'))
        need((hex(f), hex(insn.address), insn.op_str) == (r['consumer'], r['instruction'], r['operand']), f"{r['address']}: consumer")
        need(node.node.section(a) == r['section'] == node.node.section(a + n - 1), f"{r['address']}: section")
        inside = {x - a for x in node.rel if a <= x < a + n}
        need(inside == {x['offset'] for x in r.get('relocations', [])}, f"{r['address']}: slot set")
        for x, what in zip(r.get('relocations', []), r.get('slots', [])):
            need(node.rel[a + x['offset']][0] == 8 and node.rel[a + x['offset']][2] == x['addend'], f"{r['address']}: addend")
            need(node.read(x['addend'], len(what)) == what.encode(), f"{r['address']}: text")
        spans.append((a, a + n))
    need(end == len(data) and all(x[1] <= y[0] for x, y in zip(sorted(spans), sorted(spans)[1:])), 'overlap or length')


def shard(rows):
    out = []
    for k, r in enumerate(rows):
        a = int(r['address'], 16)
        row = dict(id=f'{PREFIX}{a:x}', target='node115', component='vaults',
                   label=f"{r['kind']} {r['symbol']} read by {r['consumer']}"[:160],
                   section=r['section'], address=a, size=r['size'], target_body_sha256=r['sha256'],
                   source=dict(path=f'{REL}/compiled.bin', encoding='binary', offset=r['offset'], length=r['size'], body_sha256=r['sha256']),
                   source_kind='rustc 1.95.0 data of probe.rs',
                   boundary_basis='Complete compiled object and the RIP-relative operand of a registered vaults function',
                   evidence=f'{REL}/records.json',
                   relocations=dict(path=f'{REL}/records.json', pointer=['objects', k, 'relocations']) if r.get('relocations') else None)
        out.append(row)
    return out


def others(index):
    """Extents of the node's data windows that other packets registered."""
    rows = list(index['data_windows'])
    for path in index['shards']:
        if path != SHARD:
            rows += json.loads((ROOT / path).read_text())['data_windows']
    return [(w['address'], w['address'] + w['size']) for w in rows if w['target'] == 'node115']


def registered(rows):
    """Every object is covered by a window: this packet's row, or one another packet registered first."""
    index = json.loads((ROOT / 'research/data-windows.json').read_text())
    need(SHARD in index['shards'], 'shard not in the index')
    mine = json.loads((ROOT / SHARD).read_text())['data_windows']
    want = {w['id']: w for w in shard(rows)}
    need(all(want[w['id']] == w for w in mine), 'a registered row differs')
    missing = {w['address'] for k, w in want.items() if k not in {m['id'] for m in mine}}
    other = others(index) if missing else ()
    need(all(any(x <= a < y for x, y in other) for a in missing), 'an object lost its window')
    for name in ('compiled.bin', 'records.json'):
        need(index['evidence_sha256'][f'{REL}/{name}'] == sha((HERE / name).read_bytes()), f'{name}: index digest')


def controls(node, rows, data):
    def rejected(name, rows, data):
        try:
            check(node, rows, data)
        except (ValueError, KeyError, struct.error):
            print(f'CONTROL {name}: rejected')
            return
        raise SystemExit(f'control accepted: {name}')

    for r in rows:  # one flipped bit at the start, middle and end of every object
        for at in (0, r['size'] // 2, r['size'] - 1):
            bad = bytearray(data[r['offset']:r['offset'] + r['size']])
            bad[at] ^= 1
            need(bytes(bad) != node.read(int(r['address'], 16), r['size']), 'mutation')
    bad = bytearray(data)
    bad[0] ^= 1
    rejected('a stored byte flipped', rows, bytes(bad))

    def edit(kind, change):
        new = json.loads(json.dumps(rows, sort_keys=True))
        change(next(r for r in new if r['kind'] == kind))
        return new

    rejected('an object moved by one byte', edit('constant', lambda r: r.update(address=hex(int(r['address'], 16) + 1))), data)
    rejected('a slot addend changed', edit('record', lambda r: r['relocations'][0].update(addend=r['relocations'][0]['addend'] + 1)), data)
    rejected('a slot removed', edit('record', lambda r: r.update(relocations=[], slots=[])), data)
    rejected('another consumer named', edit('constant', lambda r: r.update(consumer='0x44a97b0')), data)
    rejected('one object dropped', rows[:-1], data)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--probe', type=Path)
    ap.add_argument('--write', action='store_true')
    a = ap.parse_args()
    node = Node()
    fresh = from_probe(a.probe, node) if a.probe else {}
    if a.write:
        rows, data = records_of(node, fresh)
        check(node, rows, data)
        (HERE / 'compiled.bin').write_bytes(data)
        (HERE / 'records.json').write_text(json.dumps(dict(target_sha256=scan.SHA256, objects=rows), indent=1, sort_keys=True) + '\n')
        path = ROOT / 'research/data-windows.json'
        index = json.loads(path.read_text())
        other = others(index)
        new = [w for w in shard(rows) if not any(x < w['address'] + w['size'] and w['address'] < y for x, y in other)]
        print('registered here:', len(new), 'of', len(rows))
        (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=[], data_windows=new), separators=(',', ':'), sort_keys=True) + '\n')
        for name in ('compiled.bin', 'records.json'):
            index['evidence_sha256'][f'{REL}/{name}'] = sha((HERE / name).read_bytes())
        if SHARD not in index['shards']:
            index['shards'].append(SHARD)
        path.write_text(json.dumps(index, indent=2, sort_keys=True) + '\n')
    rows, data = json.loads((HERE / 'records.json').read_text())['objects'], (HERE / 'compiled.bin').read_bytes()
    for at, (kind, name, body, _) in fresh.items():
        r = next(r for r in rows if int(r['address'], 16) == at)
        need(body == data[r['offset']:r['offset'] + r['size']], f'{at:#x}: the fresh build differs')
    if fresh:
        print(f'BUILD PASS: {len(fresh)} objects compiled again')
    check(node, rows, data)
    registered(rows)
    kinds = {k: [sum(r['kind'] == k for r in rows), sum(r['size'] for r in rows if r['kind'] == k)] for k in ('constant', 'record')}
    print(f'CHECK PASS: {len(rows)} objects, {len(data)} bytes; [count, bytes] by kind', json.dumps(kinds, sort_keys=True))
    controls(node, rows, data)
    print('CONTROLS PASS')


if __name__ == '__main__':
    main()
