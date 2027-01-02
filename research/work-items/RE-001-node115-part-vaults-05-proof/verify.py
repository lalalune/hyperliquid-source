"""Offline differential check of the membership search. Run from repo root."""
import hashlib
import runpy
import struct
import subprocess as sp
import sys
import tempfile
from pathlib import Path

if not (__debug__):
    raise AssertionError()
here = Path(__file__).resolve().parent
sys.path.insert(0, 'tools')
prior = here.parent / 'RE-001-node115-vault-weight-update/base-movements/replay.py'
g = runpy.run_path(str(prior))
base, image, vm, mem = (g[k] for k in ('base', 'image', 'vm', 'mem'))
ctx, user, row, bucket = (g[k] for k in ('ctx', 'user', 'row', 'bucket'))
di, si, dx, ax = (g[k] for k in ('RDI', 'RSI', 'RDX', 'RAX'))
tree = ctx + 0x4000
print('RE-001 #3925 part-vaults-05', base['digest'])
window = base['window']
caller = window(0x44ae810, 0x44af2e1, 0x44aed93, 0x44aede2)
if not (caller[0x44aed93] == ('call', 'qword ptr [rip + 0x20383d7]')):
    raise AssertionError()
if not (image.relative()[0x64e7170] == g['debit']):
    raise AssertionError()
if not (caller[0x44aeddd] == ('call', '0x4472ea0')):
    raise AssertionError()
print('0x64e7170 relative', hex(g['debit']))
for start, end, lo, hi, miss in [
    (g['debit'], 0x447df3c, 0x447dc36, 0x447dd48, 0x447ded5),
    (g['credit'], 0x447329a, 0x4472f96, 0x44730a8, 0x4473235),
]:
    if not (image.exact_fde(start) == (start, end)):
        raise AssertionError()
    rows = window(start, end, lo, hi)
    if not (rows[hi-5] == ('call', '0x3708fc0')):
        raise AssertionError()
    if not (rows[lo+0x90] == ('je', hex(hi))):
        raise AssertionError()
    if not (rows[lo+0xa8] == ('jb', hex(miss))):
        raise AssertionError()
    window(start, end, miss, miss+10)
rel = sp.check_output(['objdump', '-R', 'artifacts/node/115/hl-node'], text=True)
symbol, = [r for r in rel.splitlines() if r.startswith('00000000064dfb50 ')]
if not ('GLOB_DAT' in symbol and 'memcmp@' in symbol):
    raise AssertionError()
print(symbol)
mem.statics[0x64dfb50] = 0x12345678


def evaluate(credit, key, ledger, nodes):
    mem.reset(0x10000)
    mem.put_bytes(ctx, ledger)
    mem.put_bytes(tree, nodes)
    mem.put_bytes(user, key)
    mem.put_bytes(bucket-8, struct.pack('<Q', 1))
    mem.put_bytes(row, bytes(152))
    inserts = []

    def compare(m):
        a, b, n = (m.regs[i] for i in (di, si, dx))
        if not (n == 20 and mem.bytes_at(a, n) == key):
            raise AssertionError()
        rhs = mem.bytes_at(b, n)
        m.regs[ax] = next((x-y for x, y in zip(key, rhs) if x != y), 0) & 0xffffffff

    def insert(m):
        p = m.regs[si]
        if not (mem.read(p, 8) == ctx+0x128 and mem.bytes_at(p+32, 20) == key):
            raise AssertionError()
        leaf, height, slot = struct.unpack('<QQQ', mem.bytes_at(p+8, 24))
        if not (height == 0):
            raise AssertionError()
        inserts.append(f'{leaf:x} {slot}' if leaf else 'empty')

    vm.calls = {0x4717440: lambda m: m.regs.__setitem__(ax, 0),
                0x3ee6740: lambda m: m.regs.__setitem__(ax, bucket),
                0x3708fc0: insert}
    vm.slots = {0x12345678: compare}
    vm.run(g['credit'] if credit else g['debit'], {di: ctx, si: user, dx: 1})
    if not (mem.read(row+72, 8) == (1 if credit else 2**64-1)):
        raise AssertionError()
    if not (len(inserts) <= 1):
        raise AssertionError()
    return inserts[0] if inserts else 'hit'


def address(n):
    return bytes([0x95])*19 + bytes([n])


def node(keys, children=()):
    buf = bytearray(512)
    struct.pack_into('<H', buf, 0xe6, len(keys))
    for i, n in enumerate(keys):
        buf[8+20*i:28+20*i] = address(n)
    for i, child in enumerate(children):
        struct.pack_into('<Q', buf, 0xe8+8*i, tree+512*child)
    return buf


def fixture(nodes, height):
    ledger = bytearray(0x138)
    struct.pack_into('<QQ', ledger, 0x68, row-152, 2)
    struct.pack_into('<QQ', ledger, 0x128, tree if nodes else 0, height)
    return ledger, b''.join(nodes)


def case(key, credit, ledger, nodes):
    return struct.pack('<Q20sBB', tree, key, credit, len(nodes)//512) + ledger + nodes


inputs = bytearray()
expected = []
for name, (ledger, nodes), keys in [
    ('null', fixture([], 0), [address(0)]),
    ('full', fixture([node(range(20, 221, 20))], 0),
     [address(i) for i in range(256)] + [bytes(20), bytes([255])*20]),
    ('internal', fixture([node([80, 160], [1, 2, 3]),
                          node(range(10, 61, 10)), node(range(90, 151, 10)),
                          node(range(170, 241, 10))], 1),
     [address(i) for i in range(256)]),
]:
    for credit in (0, 1):
        answers = []
        for key in keys:
            inputs += case(key, credit, ledger, nodes)
            answers.append(evaluate(credit, key, ledger, nodes))
        print(name, 'credit', credit, 'cases', len(keys), 'hits', answers.count('hit'),
              'distinct outcomes', len(set(answers)), 'first/last', answers[0], answers[-1])
        expected.extend(answers)
# Corrupt detached storage only. No native behavior asserted for invalid trees.
bad_count = bytearray(nodes)
bad_count[0xe6] = 12
bad_child = bytearray(nodes)
bad_child[0xe8:0xf0] = bytes(8)
for corrupt in (bad_count, bad_child, nodes[:512]):
    inputs += case(bytes(20), 0, ledger, corrupt)
    expected.append('invalid')

src = Path('src/node115-vault-weight-update/lib.rs')
for path in (src, src.with_name('amount.rs'), prior, Path('tools/risk_position_update115.py')):
    print(path.name, hashlib.sha256(path.read_bytes()).hexdigest())
print(sp.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
with tempfile.TemporaryDirectory(dir='work') as tmp:
    root = Path(tmp)
    for level, mutant in [(0, False), (3, False), (3, True)]:
        source = src.read_text()
        if mutant:
            old = 'key.as_slice().cmp(candidate)'
            if not (source.count(old) == 1):
                raise AssertionError()
            source = source.replace(old, 'key[..19].cmp(&candidate[..19])')
        (root/'lib.rs').write_text(source)
        (root/'amount.rs').write_bytes(src.with_name('amount.rs').read_bytes())
        flags = ['rustc', '+1.95.0', '--edition=2021', '-C', f'opt-level={level}']
        sp.run(flags + ['--crate-name=weights', '--crate-type=rlib', 'lib.rs'], cwd=root, check=True)
        sp.run(flags + [here/'probe.rs', '--extern', 'weights=libweights.rlib', '-o', 'probe'],
               cwd=root, check=True)
        output = sp.check_output([root/'probe'], input=inputs)
        actual = output.decode().splitlines()
        if not (actual[-3:] == ['invalid']*3):
            raise AssertionError()
        errors = sum(x != y for x, y in zip(expected, actual, strict=True))
        print('opt', level, 'compare bytes', 19 if mutant else 20, 'target cases', len(expected)-3,
              'differences', errors, 'corrupt rejected 3/3', hashlib.sha256(output).hexdigest())
        if not ((errors > 0) == mutant):
            raise AssertionError()
