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


# The .rela.dyn section of the digest-pinned ELF, 24-byte Elf64_Rela.
rela = image[0x6be8:0x6be8 + 0x163cc8]
slot = 0x64e4d08
records = [rela[n:n+24] for n in range(0, len(rela), 24)
           if struct.unpack_from('<Q', rela, n)[0] == slot]
record, = records
print('relative', record.hex(), flush=True)
formatter = body(0x2eabb50, 398)
trace([i for i in formatter if 0x2eabb80 <= i.address < 0x2eabbb2])
assert image[0x455d40:0x455d50] == b'0123456789abcdef'
print('455d40', image[0x455d40:0x455d50].hex(), flush=True)


def check(ins, relocation):
    calls = [i for i in ins if i.mnemonic == 'call']
    key, fmt, value, grow, fail = calls
    assert key.op_str == value.op_str
    assert 'write_str' in windows[int(key.op_str, 16)]['label']
    assert fmt.op_str.startswith('qword ptr [rip') and fmt.address + 6 + fmt.disp == slot
    assert struct.unpack('<QQq', relocation) == (slot, 8, formatter[0].address)
    pos = ins.index(fmt)
    args = [i.op_str for i in ins[pos-5:pos]]
    assert 'esi, 0x22' in args and 'ecx, 0x10' in args and 'r8d, r8d' in args
    assert ins[pos+2].op_str == 'rsi, rax' and ins[pos+3] == value
    tag, = [j for j,i in enumerate(ins) if i.mnemonic == 'cmp'
            and i.op_str in ('byte ptr [rdx], 1', 'byte ptr [r15], 1')]
    assert ins[tag+1].mnemonic == 'jne' and ins[tag+2].mnemonic == 'inc'
    nil, = [i for i in ins if i.mnemonic == 'mov' and i.op_str.endswith(', 0xc0')]
    assert value.address < int(ins[tag+1].op_str, 16) < nil.address
    for i in calls:
        if i is not fmt:
            w = windows[int(i.op_str, 16)]
            print(hex(i.address), w['id'], w['label'][:100], flush=True)


for s, size in [(0x260e230, 346), (0x44f7ef0, 354), (0x520bee0, 354)]:
    ins = body(s, size)
    trace(ins)
    if size == 354:
        k, = [ref(i) for i in ins if i.mnemonic == 'lea' and 'rip' in i.op_str]
        assert image[k:k+1] == b'c'
        print(hex(k), image[k:k+1].hex(), flush=True)
    check(ins, record)
    try:
        check(ins, record[:16] + struct.pack('<Q', 0x2eabb51))
    except AssertionError:
        print('rejected formatter +1', flush=True)
    else:
        raise ValueError('bad relocation accepted')

for s, site, dest, arg, key in [
    (0x25dd010, 0x25dd29a, 0x260e230, 'r8, [r15 + 0xa1]', b'c'),
    (0x25ddab0, 0x25dde7b, 0x260e230, 'r14, 0x94', b'cloid'),
    (0x449add0, 0x449b01e, 0x44f7ef0, 'rdx, [r15 + 0xa1]', None),
    (0x5195dd0, 0x519601e, 0x520bee0, 'rdx, [r15 + 0xa1]', None),
    (0x5178540, 0x517880a, 0x520bee0, 'rdx, [rsp + 0x76]', None),
]:
    parent = body(s)
    call(parent, site, dest)
    part = [i for i in parent if site-40 <= i.address <= site+15]
    trace(part)
    assert any(i.op_str == arg for i in part)
    if key:
        k, = [ref(i) for i in part if i.op_str.startswith('rdx, [rip')]
        length, = [i.operands[1].imm for i in part if i.mnemonic == 'mov'
                   and i.op_str.startswith('ecx, ')]
        assert image[k:k+length] == key and image[k:k+length+1] != key
        print(hex(k), key.hex(), 'rejected length +1', flush=True)
