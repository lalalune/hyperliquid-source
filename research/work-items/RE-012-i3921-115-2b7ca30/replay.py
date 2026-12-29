"""Static node #115 witness. Run from the repository root."""
from hashlib import sha256
from pathlib import Path
from struct import unpack
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
NODE = Path('artifacts/node/115/hl-node')
RANGES = {
    0x2b7ca30: [(0x2b7ccc9, 0x2b7ccf9)],
    0x2ed5b30: [(0x2ed5b30, 0x2ed5b62), (0x2ed5d76, 0x2ed5daa)],
    0x2ef3f00: [(0x2ef3f00, 0x2ef3f7f)],
    0x447fe90: [(0x447fe90, 0x447fea1), (0x44802a8, 0x4480351),
                (0x4480cd2, 0x4480d01)],
}
EDGES = {0x2b7ccf3: (0x64e77b8, 0x2ed5b30), 0x2ef3f79: (0x64e5b20, 0x447fe90),
         0x4480322: (0x64e6d20, 0x3beb980), 0x4480cf3: (0x64e4ea8, 0x4524e40)}


def require(ok, why):
    if not ok:
        raise ValueError(why)


def read(f, offset, size):
    f.seek(offset)
    return f.read(size)


def extent(f, start):
    # Digest-specific .eh_frame_hdr (datarel sdata4 pairs), pcrel sdata4 PC.
    hdr = 0xb9ea40
    encoding, _, hi = unpack('<4sII', read(f, hdr, 12))
    require(encoding == bytes.fromhex('011b033b'), 'header')
    lo = 0
    while lo < hi:
        mid = (lo + hi) // 2
        pc, rel = unpack('<ii', read(f, hdr + 12 + 8 * mid, 8))
        if hdr + pc < start:
            lo = mid + 1
        elif hdr + pc > start:
            hi = mid
        else:
            fde = hdr + rel
            length, cie, delta, size = unpack('<IIiI', read(f, fde, 16))
            require(length >= 12 and cie and fde + 8 + delta == start, 'FDE')
            return fde, size
    raise ValueError('missing start')


def witness(f):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    lines = [f'RE-012 #3921 node115 {SHA}']
    slots = {slot for slot, _ in EDGES.values()}
    relocs = {}
    for off in range(0x6be8, 0x16a8b0, 24):
        slot, kind, value = unpack('<QQq', read(f, off, 24))
        if slot in slots:
            require(kind == 8 and slot not in relocs, 'RELATIVE')
            relocs[slot] = value
    for start, spans in RANGES.items():
        fde, size = extent(f, start)
        body = read(f, start - 0x1000, size)
        lines.append(f'FDE {fde:#x} VA {start:#x}..{start+size:#x} {size} {sha256(body).hexdigest()}')
        for a, b in spans:
            require(start <= a < b <= start + size, 'bounds')
            cursor = a
            for i in md.disasm(body[a-start:b-start], a):
                lines.append(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}')
                cursor = i.address + i.size
                if i.address in EDGES:
                    slot, target = EDGES[i.address]
                    require(i.mnemonic == 'call' and i.operands[0].mem.base == cs.x86.X86_REG_RIP
                            and cursor + i.disp == slot and relocs.get(slot) == target, 'GOT')
                    lines.append(f'  RELATIVE {slot:#x} -> {target:#x}')
            require(cursor == b, 'decode')
    return '\n'.join(lines) + '\n'


def check_log(actual):
    require(actual == (HERE / 'trace.log').read_text(encoding="utf-8"), 'instruction or edge drift')


with NODE.open('rb') as f:
    h = sha256()
    for chunk in iter(lambda: f.read(262144), b''):
        h.update(chunk)
    require(h.hexdigest() == SHA, 'digest')
    trace = witness(f)
if sys.argv[1:] == ['--dump']:
    print(trace, end='')
    sys.exit()
check_log(trace)
print(trace.splitlines()[0], '4 FDEs, 4 GOT edges, exact trace')
for old, new in [('r8d, 1', 'r8d, 0'), ('r9, rax', 'r9, rdx'),
                 ('0x64e5b20', '0x64e5b28'), ('0x248]', '0x240]'), ('jo ', 'jno ')]:
    require(old in trace, old)
    try:
        check_log(trace.replace(old, new, 1))
    except ValueError:
        print('rejected trace change', old.rstrip(), '->', new.rstrip())
    else:
        raise ValueError('accepted drift')
