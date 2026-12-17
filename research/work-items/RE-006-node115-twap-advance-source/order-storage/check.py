"""Static #115 TWAP storage transitions and threshold corruption controls."""
from hashlib import sha256
from pathlib import Path
import re
import subprocess
import capstone

node = Path('artifacts/node/115/hl-node')
data = node.read_bytes()
digest = sha256(data).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('RE-006', digest, capstone.__version__)


def run(*args):
    return subprocess.check_output(args, text=True)


print(run('rustc', '-Vv'), run('readelf', '--version').splitlines()[0])
assert '0000000001419300 1418300' in run('readelf', '-WS', node)
frames = dict(re.findall(r'pc=([0-9a-f]+)\.\.([0-9a-f]+)', run('readelf', '-wf', node)))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def check(base, size, required, spans=()):
    assert int(frames[f'{base:016x}'], 16) == base + size
    raw = data[base-4096:base-4096+size]
    print('FDE', hex(base), hex(base+size), sha256(raw).hexdigest())

    def verify(buf, log):
        rows = {i.address-base: i for i in md.disasm(buf, base)}
        assert sum(i.size for i in rows.values()) == size
        for off, expected in required.items():
            i = rows[off]
            assert i.mnemonic + ' ' + i.op_str == expected
        if log:
            for off, i in rows.items():
                if off in required or any(a <= off < b for a, b in spans):
                    print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
        return rows

    rows = verify(raw, True)
    for off in required:
        bad = bytearray(raw)
        bad[off+rows[off].size-1] ^= 1
        try:
            verify(bad, False)
        except (KeyError, AssertionError):
            continue
        raise AssertionError(hex(base+off))
    print('operand corruptions rejected', len(required))


for caller, put, take, collect, promote, insert, tree_insert in [
        (0x5a10870, 0x4dd1790, 0x4ddfa30, 0x5b91300, 0x516eb70, 0x57e9850, 0x51f22f0),
        (0x5a10b10, 0x4dd7800, 0x4dde450, 0x5b80b40, 0x515c7b0, 0x57eadd0, 0x51f13e0)]:
    check(caller, 0x295, {0x260: f'call {put:#x}'}, [(0x24a, 0x26a)])
    check(put, 0x550, {
        0x37: 'cmp rax, 0x20', 0x3b: 'setb dl', 0xce: f'call {collect:#x}',
        0x190: f'je {put+0x384:#x}', 0x1a4: 'call 0x57f36b0',
        0x1ac: 'setne cl', 0x1b3: 'cmp rsi, 0x40', 0x1b7: 'setae dil',
        0x1bb: 'test cl, dil', 0x1be: f'je {put+0x25a:#x}',
        0x1ff: f'call {promote:#x}', 0x268: f'je {put+0x2f5:#x}',
        0x2ca: f'call {insert:#x}', 0x315: 'imul rax, rax, 0x70',
        0x320: f'jmp {put+0x3fe:#x}', 0x366: 'mov qword ptr [r15], r14',
        0x39c: 'imul r8, rsi, 0x68', 0x407: 'mov qword ptr [rbx + 0x60], rcx',
        0x46b: 'mov qword ptr [rax + 0x60], rcx', 0x4b5: f'call {tree_insert:#x}',
        0x4d2: 'mov byte ptr [rbx + 0x22], 2',
    }, [(0x27, 0x49), (0x183, 0x204), (0x25a, 0x26e), (0x2f5, 0x325),
        (0x366, 0x3fe), (0x3fe, 0x471)])
    check(insert, 0x121, {0x71: 'call 0x580c850', 0xa2: 'call 0x580c850'})
    check(take, 0x38b, {
        0x3b: 'call 0x57f36b0', 0x12d: 'call 0x580c850',
        0x1cf: 'cmp r15, 0x20', 0x1d3: 'setb cl', 0x1db: f'jne {take+0x30d:#x}',
        0x267: f'call {collect:#x}', 0x2fd: 'mov qword ptr [r14 + 0x10], 0',
    }, [(0x127, 0x139), (0x1bf, 0x1e1), (0x2f6, 0x30d)])
