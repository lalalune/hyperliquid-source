"""Run from the repository root. Only the independently built probe runs natively."""
import hashlib
import pathlib
import struct
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

P = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(P.parents[2] / 'tools'))
import x86_115 as x

if not __debug__:
    raise SystemExit('assertions required')
digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
image = x.load_image(expected=digest)
print('node #115', digest)
cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True
instructions = {}
for start, end in [(0x154ad50, 0x154af9d), (0x4526e40, 0x45270f8)]:
    assert image.exact_fde(start) == (start, end)
    pos = image.offset(start)
    body = image.blob[pos:pos + end - start]
    print('FDE', hex(start), hex(end), len(body), hashlib.sha256(body).hexdigest())
    for ins in cs.disasm(body, start):
        instructions[ins.address] = ins
    assert ins.address + ins.size == end
call = instructions[0x4526eec]
slot = call.address + call.size + call.disp
assert call.mnemonic == 'call' and slot == 0x64e1060 and image.relative()[slot] == 0x154ad50
print('R_X86_64_RELATIVE', hex(slot), '-> 0x154ad50')
for va in [0x4526eec, 0x4526ef2, 0x4526ef7, 0x154ad81, 0x154ad9b, 0x154adca,
           0x154ae0d, 0x154ae17, 0x154ae27, 0x154ae64, 0x154ae71, 0x154ae78,
           0x154aea9, 0x154aeba, 0x154aec1, 0x154aec7, 0x154aed0, 0x154af6b]:
    ins = instructions[va]
    print(f'{va:x} {ins.bytes.hex()} {ins.mnemonic} {ins.op_str}')

H = x.HEAP_BASE
OUT = H + 0x10000
machine = x.Machine(image)
mem = machine.memory
read = mem.read
stream = bytearray()
expected = bytearray()
stats = {}


def case(group, data, network, key, mode=255, root=H, height=1, invalid=False):
    stream.extend(struct.pack('<BQQBB', len(data)//512, root, height, network, mode))
    stream.extend(key.to_bytes(16, 'little') + data)
    if invalid:
        expected.extend(bytes([0]) + b'\xd3'*21)
        return
    mem.put_bytes(H, data)
    mem.put_bytes(OUT-1, b'\xd3'*23)
    globals_ = {(0x64f0110, 8): root, (0x64f0118, 8): height}
    mem.read = lambda a, n: globals_[(a, n)] if (a, n) in globals_ else read(a, n)
    machine.regs[x.RBX] = OUT
    machine.regs[x.RCX] = network
    machine.regs[x.RSI] = key & ((1 << 64)-1)
    machine.regs[x.RDX] = key >> 64
    pc = 0x154ad81
    for _ in range(1500):
        if pc == 0x154af6e:
            break
        assert 0x154ad81 <= pc < 0x154aed7 or pc == 0x154af6b
        if pc not in machine.cache:
            row = x.decode(machine.read_code, pc)
            assert row.size == instructions[pc].size
            machine.cache[pc] = row
        pc = machine.step(machine.cache[pc])
    else:
        raise AssertionError('unterminated lookup')
    assert mem.read(OUT-1, 1) == mem.read(OUT+21, 1) == 0xd3
    reply = mem.bytes_at(OUT, 21)
    stats.setdefault(group, [0, 0])[reply[0]] += 1
    expected.extend(b'\x01' + reply)
    return reply


def tree(data, base, keys, inner):
    # 11 separators, 12 leaves of five rows each. Record indices are in-order.
    for n in range(13):
        at = base + n*512
        rows = range(5, 71, 6) if n == 0 else range(6*n-6, 6*n-1)
        struct.pack_into('<H', data, at + (0x196 if inner else 0x112), len(rows))
        if not n:
            for edge in range(12):
                struct.pack_into('<Q', data, at + (0x1a0 if inner else 0x120) + 8*edge,
                                 H + base + 512*(edge+1))
        for j, i in enumerate(rows):
            if inner:
                off = at + j*16
                data[off:off+16] = keys[i].to_bytes(16, 'little')
                off = at + 0xb8 + j*20
                data[off:off+20] = bytes(range(i, i+20))
            else:
                data[at+0x114+j] = keys[i]
                struct.pack_into('<QQQ', data, at+8+j*24, H+13*512, 1, 71)


networks = [2, 3] + list(range(6, 213, 3))
names = [int.from_bytes(b'Bridge2'+s, 'little') for s in
         (b'Local', b'Sandbox', b'Testnet', b'Mainnet')]
keys = sorted(names + [0, (1 << 64)-1, 1 << 64, (1 << 128)-1]
              + [i << 122 for i in range(1, 64)])
data = bytearray(26*512)
tree(data, 0, networks, False)
tree(data, 13*512, keys, True)
for mode, key in enumerate(names):
    reply = case('wrapper', data, 2 if mode == 3 else 3, key, mode)
    assert reply[0] == 1 and reply[1] == keys.index(key)
for network in range(256):
    reply = case('outer', data, network, keys[5])
    assert reply[0] == (network in networks)
# Invalidate just the selected descriptor. All competing networks still hit.
for i, network in enumerate(networks):
    node, j = divmod(i, 6)
    node, j = (0, node) if j == 5 else (node+1, j)
    changed = bytearray(data)
    struct.pack_into('<QQQ', changed, node*512 + 8 + j*24, 0, 0, 0)
    assert case('descriptor', changed, network, keys[5]) == bytes([0])+bytes([0xd3])*20
for key in sorted({k+d for k in keys for d in (-1, 0, 1) if 0 <= k+d < 1 << 128}):
    reply = case('inner', data, networks[65], key)
    assert reply[0] == (key in keys)
    if reply[0]:
        assert reply[1] == keys.index(key)
# A one-bit change in a stored high limb turns a full hit into a miss.
changed = bytearray(data)
changed[13*512 + 8] ^= 1
assert keys[4] < (keys[5] ^ (1 << 64)) < keys[6]
assert case('key-bit', changed, 2, keys[5])[0] == 0
case('empty', data, 3, 0, root=0)
empty = bytearray(data)
struct.pack_into('<Q', empty, 8, 0)
case('empty', empty, networks[5], 0)
bad = bytearray(data)
struct.pack_into('<H', bad, 13*512+0x196, 12)
case('bad', bad, 2, 0, invalid=True)
case('bad', data[:512], 2, 0, invalid=True)
case('bad', data, 2, 0, height=64, invalid=True)
assert {0x154ae0d, 0x154aea9, 0x154aec7, 0x154aed0, 0x154af6b} <= machine.cache.keys()
print('visited PCs', len(machine.cache), 'miss/hit', stats)
print('oracle + rejection records', len(expected)//22, hashlib.sha256(expected).hexdigest())
source = 'src/node115-bridge-request-abi/src/lib.rs'
rust = ['rustc', '+1.95.0', '--edition=2021']
with tempfile.TemporaryDirectory(dir='work') as tmp:
    lib = tmp + '/libnode115_bridge_request_abi.rlib'
    for level in ('0', '3'):
        flags = rust + ['-C', 'opt-level='+level]
        subprocess.run(flags + ['--crate-name', 'node115_bridge_request_abi',
                                '--crate-type=rlib', source, '-o', lib], check=True)
        subprocess.run(flags + [str(P/'probe.rs'), '--extern', 'node115_bridge_request_abi='+lib,
                                '-o', tmp+'/probe'], check=True)
        got = subprocess.check_output([tmp+'/probe'], input=stream)
        assert len(got) == len(expected)
        for i in range(0, len(got), 22):
            assert got[i:i+22] == expected[i:i+22], (i//22, got[i:i+22].hex(), expected[i:i+22].hex())
        print('opt-level', level, 'matched', len(got), 'bytes, including 3 rejected snapshots')
