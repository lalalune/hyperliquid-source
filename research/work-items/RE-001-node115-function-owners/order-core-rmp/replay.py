"""Offline RE-001 #11362. Run from repository root with Python 3 and Capstone."""
import csv
import gzip
import hashlib
import json
import struct
import sys
from pathlib import Path

import capstone as cs

sys.path.insert(0, 'tools')
from fde_extents import eh_frame_records

digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
image = Path('artifacts/node/115/hl-node').read_bytes()
sha = lambda b: hashlib.sha256(b).hexdigest()
assert __debug__ and sha(image) == digest
if not __debug__:
    raise RuntimeError('run without -O')
print(digest, sys.version.split()[0], 'capstone', cs.__version__, flush=True)
frames = {f['start']: f for f in eh_frame_records(image)[1]}
catalogue = json.loads(Path('research/catalogue/byte-coverage.json').read_text())
windows = {w['start']: w for w in catalogue['windows'] if w['target'] == 'node115'}
with gzip.open(Path(__file__).resolve().parents[1] / 'owners.tsv.gz', 'rt') as stream:
    owners = {int(r['start_va'], 16): r for r in csv.DictReader(stream, delimiter='\t')}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def body(s, size=None):
    f = frames[s]
    e = f['end']
    assert 0x1419300 <= s < e <= 0x63f0a00
    data = image[s-4096:e-4096]
    assert size is None or len(data) == size
    ins = list(md.disasm(data, s))
    assert ins[-1].address + ins[-1].size == e
    print('FDE', hex(f['fde']), hex(s), hex(e), len(data), sha(data), owners[s]['class'], flush=True)
    if s in windows:
        w = windows[s]
        assert w['end'] == e and w['target_body_sha256'] == sha(data)
        print(w['id'], w['label'], flush=True)
    return ins


def ref(i):
    assert i.mnemonic == 'lea' and 'rip' in i.op_str
    t = i.address + i.size + i.disp
    assert 0x430400 <= t < 0xb9ea40
    return t


def trace(ins):
    for i in ins:
        print(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip(), flush=True)


def call(ins, site, dest):
    i = next(i for i in ins if i.address == site)
    assert i.mnemonic == 'call' and i.op_str == hex(dest)
    print('edge', hex(site), i.bytes.hex(), hex(dest), flush=True)


def dispatch(s, parent, site):
    p = body(parent)
    call(p, site, s)
    trace([i for i in p if site-24 <= i.address < site+20])
    ins = body(s, 385 if s == 0x260ef80 else 505)
    trace(ins)
    refs = [ref(i) for i in ins if i.mnemonic == 'lea' and 'rip' in i.op_str]
    key, table = refs[:2]
    assert image[key:key+1] == b'd'
    print('key', hex(key), 'table', hex(table), flush=True)
    indices = {i.address: k for k, i in enumerate(ins)}
    raw = image[table:table+44]
    print('i32le', raw.hex(), flush=True)

    def decode(data, emit=True):
        tags = []
        for tag, delta in enumerate(struct.unpack('<11i', data)):
            a = table + delta
            block = ins[indices[a]:]
            literal = next(ref(i) for i in block if i.mnemonic == 'lea' and
                           'rip' in i.op_str and i.op_str.startswith(('r9,', 'rsi,')))
            tags.append(chr(image[literal]))
            if emit:
                print(tag, hex(a), hex(literal), tags[-1], flush=True)
        return ''.join(tags)
    assert decode(raw) == 'lmTtSsvdbwz'
    print('negative swap 0/1', flush=True)
    assert decode(raw[4:8]+raw[:4]+raw[8:], False) != 'lmTtSsvdbwz'
    try:
        decode(struct.pack('<i', s+1-table) + raw[4:], False)
    except KeyError:
        print('rejected misaligned entry', flush=True)
    else:
        raise AssertionError('accepted non-instruction target')
    if s == 0x260ef80:
        assert image[refs[4]:refs[4]+16] == b'OrderDescription'
        print(hex(refs[4]), image[refs[4]:refs[4]+16], flush=True)
        call(ins, 0x260efa3, 0x25e8750)
        call(ins, 0x260f02f, 0x2278ae0)
        call(ins, 0x260f0df, 0x25e8750)
        assert owners[s]['class'] == 'unknown'
        assert not any(w['start'] < frames[s]['end'] and w['end'] > s
                       for w in list(windows.values()) + catalogue['extent_mismatches']
                       if w['target'] == 'node115')
    else:
        assert windows[s]['component'] == 'orderbook'


for addr in [0x2278ae0, 0x25e8750]:
    body(addr)
for args in [(0x260ef80, 0x25dd010, 0x25dd264), (0x44fb490, 0x449add0, 0x449aff3),
             (0x520b570, 0x5195dd0, 0x5195ff3)]:
    dispatch(*args)
print('PASS description dispatch 33/33, swapped pairs rejected 3/3', flush=True)
