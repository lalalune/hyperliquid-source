# SPDX-License-Identifier: MIT
"""Static RE-010 comparison. Run from repository root with assertions enabled."""
import csv
import hashlib
import json
import struct
import sys
from pathlib import Path

import capstone as cs

if not __debug__ or sys.argv[1:] not in (['baseline'], ['wb']):
    raise SystemExit('python3 -IB replay.py baseline|wb')

root = Path('research/work-items')
packet = root / 'RE-010-node115-exchange-map-readers'
owner = root / 'RE-001-i11362-w01-exchange-json-map-owner'
sha = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
node = open('artifacts/node/115/hl-node', 'rb')
assert hashlib.file_digest(node, 'sha256').hexdigest() == sha
print(sys.argv[1], sha, 'capstone', cs.__version__)


def checked(p, digest):
    data = p.read_bytes()
    assert hashlib.sha256(data).hexdigest() == digest
    return data


def read(offset, size):
    node.seek(offset)
    data = node.read(size)
    assert len(data) == size
    return data


def decode(body, base):
    d = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    d.detail = True
    rows = {i.address: i for i in d.disasm(body, base)}
    assert sum(i.size for i in rows.values()) == len(body)
    return rows


def prefix(rows, pc):
    # A linear codegen comparison, not a feasible-path assertion.
    out = []
    calls = 0
    for _ in range(64):
        i = rows[pc]
        pc += i.size
        if i.mnemonic == 'jae' and out[-1].mnemonic == 'bt':
            pc = i.operands[0].imm  # JSON non-whitespace
        out.append(i)
        calls += i.mnemonic == 'call'
        if calls == 2 or i.mnemonic == 'jmp':
            return out
    raise ValueError('unterminated prefix')


def evidence(h):
    return ' '.join(f'{i.address:x}/{i.bytes.hex()}' for i in h)


def has_second(h):
    return h[-1].mnemonic == 'call'


def guard(h):
    return next(i.disp for i in h[:3] if i.mnemonic == 'cmp' and 'rsp' in i.op_str)


def slot(h, start):
    return [(i.mnemonic, i.disp-start) for i in h
            if 'rsp +' in i.op_str and start <= i.disp < start + 7328]


def ref(model, call):
    return next(f for f in model['fields'] if call.address < f['offset'] < call.address+call.size)


def noncopy(model, paths):
    return {k for k, h in enumerate(paths) if has_second(h)
            and ref(model, h[-1])['symbol'] != 'memcpy'}


def target_noncopy(paths):
    return {k for k, h in enumerate(paths) if has_second(h)
            and not ('rip' in h[-1].op_str and rip(h[-1]) == 0x64df508)}


def rip(i):
    return i.address + i.size + i.disp


blob = checked(packet/'bodies.bin', '7d477eb3cf13f09935bd536f113d06bcea6089874014d542e192ca465722822d')
models = json.loads(checked(packet/'records.json', 'a62fb69107881dba7c83cbcdbc74e068241307974c71b3c0bdf019b68c97542a'))['models']
builds = json.loads(checked(packet/'cases.json', 'f4e1a0c7a0222873bdf6a9cc2ad9190b8e6227f43df3d1c097cfdf1d9a101d7f'))['builds']
checked(packet/'harness/l/src/exchange.rs', '2118a08b397f9e5927d875bc5b721ec28e271bf5f59bd11f40e50e7c3338af98')
fields = list(csv.DictReader(checked(owner/'fields.tsv', 'bce3bc7e8fe3ef4d700ee0d9dc816ab079d929d8aaf6a17bd35eaa13053f2ad1').decode().splitlines(), delimiter='\t'))
assert len(fields) == 59
compiled = []
for idx, name in [(0, 'first'), (2, 'second'), (3, 'first_json')]:
    model = models[idx]
    off = model['source_offset']
    body = blob[off:off+model['bytes']]
    assert hashlib.sha256(body).hexdigest() == model['body_sha256']
    rows = decode(body, 0)
    paths = [prefix(rows, s) for s in model['fields'][0]['table'][:59]]
    assert len(paths) == 59
    compiled.append(paths)
    print(name, builds[name]['cargo'][-1], model['address'], len(body), model['body_sha256'])
    if idx == 3:
        first_json = rows

wa, wb, old = compiled
a, b, j = [noncopy(models[i], h) for i, h in zip((0, 2, 3), compiled)]
predicted = j if sys.argv[1] == 'baseline' else (j - (a-b)) | (b-a)
print('noncopy second calls', sorted(a), sorted(b), sorted(j), 'prediction', sorted(predicted))
start = 0x3efb050
length, delta, rel, size = struct.unpack('<IIiI', read(0x1271c44, 16))
assert (length, 0x1271c48-delta, 0x1271c4c+rel, size) == (104, 0x103d604, start, 77663)
body = read(start-4096, size)
target = decode(body, start)
print('target', hex(start), size, len(target), hashlib.sha256(body).hexdigest())
assert rip(target[0x3efb236]) == 0x7becd4
table = [0x7becd4+d for d in struct.unpack('<59i', read(0x7becd4, 236))]
assert table == [int(f['dispatch_target'], 16) for f in fields]
actual = [prefix(target, s) for s in table]
assert struct.unpack('<QQq', read(0x1639b0, 24)) == (0x64df508, (7 << 32) | 6, 0)
assert read(0x3af0 + int.from_bytes(read(0x340+7*24, 4), 'little'), 7) == b'memcpy\0'
truth = target_noncopy(actual)
print('observed', sorted(truth), 'agreement', 59-len(predicted ^ truth), '/59')
print('all second calls XOR transfer misses', [k for k in range(59)
      if sum(has_second(group[k]) for group in [wa, wb, old, actual]) % 2])
assert j ^ truth == {21, 34, 35, 36, 40, 48}
assert (j - (a-b)) | (b-a) == truth

# Establish adjacent source slots from the two final copy arguments.
for rows, base, small, large in [(first_json, 0x1d7f620, 0x1d90607, 0x1d909cc),
                                 (target, 0, 0x3f0c16c, 0x3f0c4fa)]:
    p, q = rows[small-base], rows[large-base]
    assert p.op_str.startswith('rsi, [rsp') and q.op_str.startswith('rsi, [rsp')
    assert q.disp-p.disp == 3000
    assert rows[p.address+p.size].op_str == 'edx, 0xbb8'
    assert rows[q.address-8].op_str == 'edx, 0x10e8'
    print('copy sources', hex(p.disp), hex(q.disp), evidence([p,q]))

diff = []
for k, (left, right) in enumerate(zip(old, actual)):
    p, q = slot(left, 0x950), slot(right, 0x940)
    if p != q:
        diff.append(k)
    print(k, fields[k]['field'], 'second', ''.join(str(int(has_second(group[k]))) for group in
          (wa, wb, old, actual)), 'slots', p, '=' if p == q else q)
    if p != q or k in a ^ b:
        chosen = left if sys.argv[1] == 'baseline' else wb[k]
        print('object', evidence(chosen))
        print('node', evidence(right))
assert diff == [2, 48, 56, 57, 58]
print('slot prefix mismatches', diff)
for rows, lo in [(first_json, 0x950), (target, 0x940)]:
    uses = slot(rows.values(), lo)
    vec = [i for i in rows.values() if i.mnemonic == 'movaps' and lo <= i.disp < lo+3000
           and 'rsp +' in i.op_str]
    print('full direct', sum(o < 3000 for _, o in uses), sum(o >= 3000 for _, o in uses),
          'aligned moves', len(vec), evidence(vec))

# The direct-store prediction uses the field's own duplicate guard as its origin.
for k in sorted(a ^ b):
    h = actual[k]
    g = guard(h)
    if k not in truth:
        assert h[-1].mnemonic == 'jmp'
        assert [i.disp-g for i in h[4:] if 'rsp +' in i.op_str and g <= i.disp < g+32] == [16, 0, 8]
        print('direct', k, hex(g), 'tail pointer +16, words +0/+8')
assert struct.unpack('<QQq', read(0x1349b8, 24)) == (0x64df4a0, 8, 0x635de30)


def tail(h):
    # Begin at the last load of the old value through its duplicate guard.
    idx = max(j for j, i in enumerate(h) if i.mnemonic == 'mov' and
              i.op_str.startswith('rax, qword ptr [rsp') and i.disp == guard(h))
    return h[idx:]


def compare(left, right):
    if len(left) != len(right):
        return False
    for x, y in zip(left, right):
        if x.mnemonic != y.mnemonic or x.size != y.size:
            return False
        if x.mnemonic in ('jo', 'je', 'call'):
            if x.bytes[:-4] != y.bytes[:-4]:
                return False
        elif x.mnemonic == 'mov' and 'rsp +' in x.op_str:
            if x.bytes[:-4] != y.bytes[:-4] or x.disp-left[0].disp != y.disp-right[0].disp:
                return False
        elif x.bytes != y.bytes:
            return False
    return True


for k in sorted(b-a):
    u, v = tail(wb[k]), tail(actual[k])
    bind = ref(models[2], u[-1])
    assert bind['symbol'] == '_rjem_sdallocx' and int(bind['target'], 16) == 0x635de30
    assert rip(v[-1]) == int(bind['slot'], 16) == 0x64df4a0
    assert compare(u, v) and not compare(tail(wb[55-k]), v)
    raw, real = [b''.join(i.bytes for i in seq) for seq in [u, v]]
    assert all(i.mnemonic == j.mnemonic for i, j in zip(u, v))
    assert sum(i.mnemonic in ('je', 'jo') for i in u) == 3
    assert [i.disp-guard(wb[k]) for i in u if 'rsp +' in i.op_str] == [0, 8]
    print('wb check', k, 'compiled', raw.hex(), 'node', real.hex())
    print('raw', sum(x == y for x, y in zip(raw, real)), '/', len(raw),
          'nonrel', sum(x == y for x, y in zip(raw[:-4], real[:-4])), '/', len(raw)-4,
          'fixed', len(raw)-24, 'slot', hex(rip(v[-1])), bind['target'])
    bad = bytearray(real)
    bad[-9] ^= 1
    assert not compare(u, list(decode(bad, 0).values()))
    bad = bytearray(real)
    bad[-1] ^= 1
    assert rip(list(decode(bad, v[0].address).values())[-1]) != 0x64df4a0
print('PASS wrong row, arithmetic mutation and GOT mutation rejected')

# Test a narrow inference: for lost non-copy second calls only, omit aligned
# staging stores in the small slot. Keep every other baseline stack use.
remaining = []
for k, h in enumerate(old):
    pattern = slot(h, 0x950)
    if k in a-b:
        pattern = [(op, off) for op, off in pattern if not (op == 'movaps' and off < 3000)]
    if pattern != slot(actual[k], 0x940):
        remaining.append(k)
assert remaining == [2, 56, 57, 58]
print('slot prediction after removing staging', remaining)
assert guard(old[48]) == 0x318
assert any(i.mnemonic == 'je' and i.operands[0].imm == 0x37a8 for i in old[48])
for start_at in (0x37a8, 0x11f97):
    block = list(first_json[pc] for pc in first_json if start_at <= pc < start_at+76)[:9]
    assert [i.disp for i in block[:6]] == [0x318, 0x320, 0x950, 0x960, 0x970, 0x328]
    assert [i.mnemonic for i in block] == ['mov']*2 + ['movaps']*3 + ['lea'] + ['movups']*3
    print('same destination', evidence(block))
print('RE-010 #3919 python3 -IB research/work-items/RE-010-i3919-compiled-3efb050-115/replay.py', sys.argv[1])
