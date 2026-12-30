#!/usr/bin/env python3
"""Registry rows of this packet: the function 0x4e11020 and its switch table, each in a shard of its own.

  register.py --check   compare the live rows with the packet (default)
  register.py --apply   write them; refuses if another window already covers one byte of either
"""
from hashlib import sha256
import json
import os
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path(os.environ.get('HL_ROOT', HERE.parents[2]))
sys.path.insert(0, str(HERE))
import compare  # noqa: E402
PACKET = 'research/work-items/RE-005-i3912-byte-element-4e11020'
INDEX = {'windows': 'research/byte-windows.json', 'data_windows': 'research/data-windows.json'}
SHARD = {'windows': 'research/byte-windows/aw-byte-element-4e11020-3912.json',
         'data_windows': 'research/data-windows/aw-byte-element-4e11020-3912-data.json'}
FILES = {'windows': ('placed.bin', 'records.json'), 'data_windows': ('table.bin', 'records.json')}


def h(b):
    return sha256(b).hexdigest()


def rows():
    record, = json.loads((HERE / 'records.json').read_text(encoding="utf-8"))['records']
    placed, table = (HERE / 'placed.bin').read_bytes(), (HERE / 'table.bin').read_bytes()
    # Nothing is registered, or accepted as registered, that compare.py does not accept.
    node = compare.Node()
    compare.require(h(node.data) == compare.SHA, 'target digest')
    _, filled = compare.verify(node, record, (HERE / 'body.bin').read_bytes())
    address, = [r['address'] for r in record['referents'].values() if 'arms' in r]
    compare.require(placed == filled == node.read(record['start'], len(filled)), 'placed.bin')
    compare.require(table == compare.table_bytes(record, address) == node.read(address, 4 * compare.ARMS), 'table.bin')
    start, n = record['start'], len(record['relocations'])
    source = lambda name, body: dict(path=f'{PACKET}/{name}', encoding='binary', offset=0, length=len(body), body_sha256=h(body))  # noqa: E731
    code = dict(id='node115-aw-byte-element-4e11020', target='node115', component='action-wire', start=start, end=record['end'],
                label='SeqDeserializer::next_element_seed over bytes for the tagged enum Action (0x4e11020)',
                target_body_sha256=record['target_body_sha256'], source=source('placed.bin', placed),
                source_kind=f'first-party clean-room rebuild, rustc 1.95.0 ThinLTO; {n} relocation fields filled with the destinations '
                            'bound in records.json',
                boundary_basis='Complete node #115 .text FDE and whole post-LTO STT_FUNC of the same size', evidence=f'{PACKET}/records.json')
    data = dict(id='node115-aw-byte-element-data-915e14', target='node115', component='action-wire', section='.rodata', address=address,
                size=len(table), label=f'switch table of {start:#x}', target_body_sha256=h(table),
                source=source('table.bin', table), source_kind='Compiled switch table; cell = compiled arm offset + function address - table address',
                boundary_basis='All 92 compiled cells; address from the bound operand', evidence=f'{PACKET}/records.json', relocations=None)
    return {'windows': [code], 'data_windows': [data]}


def load(path):
    return json.loads((ROOT / path).read_text(encoding="utf-8"))


def span(row):
    start = row.get('start', row.get('address'))
    return start, row.get('end', start + row.get('size', 0))


def apply():
    for key, new in rows().items():
        index, shard = load(INDEX[key]), SHARD[key]
        live = list(index.get(key) or [])
        for path in index['shards']:
            if path != shard:
                live += load(path).get(key) or []
        for row in live:
            for want in new:
                (a, b), (c, d) = span(row), span(want)
                if row.get('target') == 'node115' and a < d and c < b:
                    raise SystemExit(f"{row['id']} already covers {c:#x}")
        for name in FILES[key]:
            index['evidence_sha256'][f'{PACKET}/{name}'] = h((HERE / name).read_bytes())
        if shard not in index['shards']:
            index['shards'].append(shard)
        document = dict(schema_version=1, windows=new) if key == 'windows' else dict(schema_version=1, windows=[], data_windows=new)
        (ROOT / shard).write_text(json.dumps(document, separators=(',', ':')) + '\n', encoding="utf-8")
        text = json.dumps(index, separators=(',', ':'), ensure_ascii=False) if key == 'windows' else json.dumps(index, indent=2, separators=(',', ': '))
        (ROOT / INDEX[key]).write_text(text + '\n', encoding="utf-8")
    print('registered')


def bound():
    """Every function and data destination lies in a registered window, a function at its start; imports are named by the loader."""
    record, = json.loads((HERE / 'records.json').read_text(encoding="utf-8"))['records']
    windows = {key: [span(row) for path in [None, *load(INDEX[key])['shards']]
                     for row in load(path or INDEX[key]).get(key) or [] if row.get('target') == 'node115'] for key in INDEX}
    starts, count = {a for a, _ in windows['windows']}, 0
    for symbol, ref in record['referents'].items():
        if 'import' in ref:
            continue
        code, at = 'node_bytes' in ref, ref.get('got_function', ref['address'])
        ok = at in starts if code else any(a <= at < b for a, b in windows['data_windows'])
        if not ok:
            raise ValueError(f'{symbol}: {at:#x} is in no registered window')
        count += 1
    print(f'{count} destinations lie in registered windows')


def check():
    for key, want in rows().items():
        if load(SHARD[key])[key] != want or SHARD[key] not in load(INDEX[key])['shards']:
            raise ValueError(f'{SHARD[key]} differs from the packet')
    print('1 function row and 1 data row agree with the packet')
    bound()


if __name__ == '__main__':
    if sys.argv[1:] not in ([], ['--check'], ['--apply']):
        raise SystemExit(__doc__)
    apply() if sys.argv[1:] == ['--apply'] else check()
