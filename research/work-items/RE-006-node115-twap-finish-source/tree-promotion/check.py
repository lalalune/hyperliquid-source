"""RE-006 static comparison. Run from checkout root with fresh build directories."""
import json
import re
import struct
import subprocess
import sys
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

import capstone

here = Path(__file__).resolve().parent
node = Path('artifacts/node/115/hl-node')
data = node.read_bytes()
digest = sha256(data).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('RE-006 #115', digest, sys.version.split()[0], capstone.__version__)
for name in ('tree.rs', 'main.rs', 'Cargo.toml', 'Cargo.lock', 'build.sh'):
    print(name, sha256((here / name).read_bytes()).hexdigest())


def run(*args):
    return subprocess.check_output(args, text=True)


print(run('rustc', '-Vv'), run('cargo', '-V'), run('objdump', '--version').splitlines()[0])
section = next(x for x in run('readelf', '-WS', node).splitlines() if ' .text ' in x)
assert '0000000001419300 1418300' in section
print(section)
frames = dict(re.findall(r'pc=([0-9a-f]+)\.\.([0-9a-f]+)', run('readelf', '-wf', node)))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def body(base, size):
    assert int(frames[f'{base:016x}'], 16) == base + size
    raw = data[base-4096:base-4096+size]
    print('FDE', hex(base), hex(base+size), sha256(raw).hexdigest())
    return raw


def extract(build, marker='SpecFromIter'):
    matches = []
    for obj in build.glob('release/deps/*tree*.rcgu.o.rcgu.o'):
        for row in run('objdump', '-h', obj).splitlines():
            if '.text.' in row and marker in row and 'from_iter17' in row:
                matches.append((obj, row.split()[1]))
    (obj, sec), = matches
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / 'body'
        run('objcopy', '-O', 'binary', '-j', sec, obj, path)
        raw = path.read_bytes()
    rel = run('objdump', '-r', '-j', sec, obj).split('OFFSET')[-1].splitlines()[1:]
    return sec, raw, [x.split() for x in rel if x.strip()]


first, second = [extract(Path(sys.argv[1]) / x) for x in ('a', 'b')]
assert first == second
sec, raw, records = first
print(sec, len(raw), sha256(raw).hexdigest(), raw.hex())
assert len(raw) == 0x212 and len(records) == 5
slots = {
    'handle_error': (0x64df498, 0x141e264),
    '_rjem_malloc': (0x64df480, 0x6355830),
    '_rjem_sdallocx': (0x64df4a0, 0x635de30),
}
direct = {'_Unwind_Resume': 0x63f0a50}
dynamic = run('readelf', '-Wr', node).splitlines()
windows = json.loads(Path('research/byte-windows.json').read_text(encoding="utf-8"))['windows']
for name, (slot, dest) in slots.items():
    row, = [s for s in dynamic if s.startswith(f'{slot:016x} ')]
    assert 'R_X86_64_RELATIVE' in row and int(row.split()[-1], 16) == dest
    print(row)
for name, dest in [(k, v[1]) for k, v in slots.items()]:
    assert any(w['start'] == dest and name in w['label'] for w in windows)
plt = run('objdump', '-d', '--start-address=0x63f0a50', '--stop-address=0x63f0a56', node)
assert '_Unwind_Resume@plt' in plt and '64ee178' in plt
assert any(x.startswith('00000000064ee178 ') and '_Unwind_Resume@' in x for x in dynamic)
print(plt.splitlines()[-2:])
edges = {}
for addr, kind, val in records:
    print(addr, kind, val)
    off = int(addr, 16)
    assert val.endswith('-0x0000000000000004') and raw[off:off+4] == bytes(4)
    if kind == 'R_X86_64_PLT32':
        dest, = [v for k, v in direct.items() if k in val]
        assert raw[off-1] == 0xe8
    else:
        assert kind == 'R_X86_64_GOTPCREL' and raw[off-2:off] == b'\xff\x15'
        dest, = [v[0] for k, v in slots.items() if k in val]
    edges[off] = dest
assert len(edges) == len(records)


def place(base, offsets, raw=raw):
    result = bytearray(raw)
    for off, dest in offsets.items():
        struct.pack_into('<i', result, off, dest - base - off - 4)
    return result


base = 0x5b6fe00
for caller, builder in [(0x4dd1790, 0x516eb70), (0x4dd7800, 0x515c7b0)]:
    for start, size, offset, target in [(caller, 0x550, 0x1ff, builder),
                                        (builder, 0x198, 0x2c, base)]:
        ins = {i.address-start: i for i in md.disasm(body(start, size), start)}
        i = ins[offset]
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
        assert i.mnemonic == 'call' and i.op_str == hex(target)
expected = body(base, len(raw))
placed = place(base, edges)
print('raw differences', sum(a != b for a, b in zip(raw, expected)), 'placed', placed.hex())
assert expected == placed
assert sum(i.size for i in md.disasm(expected, base)) == len(expected)
for j in range(len(expected)):
    bad = placed.copy()
    bad[j] ^= 1
    assert bad != expected
for off, dest in edges.items():
    print(hex(base+off), '->', hex(dest))
    assert place(base, {**edges, off: dest+1}) != expected
print(len(raw), 'exact bytes and byte mutations rejected,', len(edges), 'destination mutations rejected')
