"""Static comparison of both volume chains and Rust trace validation."""
import capstone as cs
from hashlib import sha256
from pathlib import Path
import struct
import subprocess

assert __debug__
b = Path('artifacts/node/115/hl-node').read_bytes()
digest = sha256(b).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('RE-004 fees #115', digest, 'capstone', cs.__version__)
for cmd in ['rustc -V', 'cargo -V', 'python3 -V']:
    print(subprocess.check_output(cmd.split(), text=True).strip())
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def body(va, fde, size):
    delta, n = struct.unpack_from('<iI', b, fde+8)
    assert (fde+8+delta, n) == (va, size)
    raw = b[va-4096:va-4096+n]
    print('FDE', hex(fde), hex(va), n, sha256(raw).hexdigest())
    ins = list(md.disasm(raw, va))
    assert sum(i.size for i in ins) == size
    return ins


def compare(left, right):
    assert left.size == right.size
    a, z = left.bytes, right.bytes
    if a == z:
        return
    if left.mnemonic == 'call' and left.operands[0].type == cs.CS_OP_IMM:
        x, y = left.operands[0].imm, right.operands[0].imm
        assert x == y or (x, y) in [(0x561dba0, 0x56195a0), (0x543e100, 0x543dc50)]
        off = left.imm_offset
    else:
        off = left.disp_offset
        assert left.disp_size == right.disp_size == 4
        if 'rip' in left.op_str:
            x, y = [i.address+i.size+i.disp for i in (left, right)]
            assert x == y
        else:
            x, y = left.disp, right.disp
            assert (x, y) in [(0x7d0, 0x1340), (0x7c8, 0x1338)]
    assert a[:off]+a[off+4:] == z[:off]+z[off+4:]
    print('field', hex(left.address+off), hex(x), hex(y))


chains = []
for a, d, f, g, n in [(0x5ab7f60, 0x5ab80d0, 0xfc7310, 0xfc735c, 363),
                      (0x561dba0, 0x56195a0, 0xf886e8, 0xf88258, 663),
                      (0x543e100, 0x543dc50, 0xf7f058, 0xf7f008, 1188)]:
    l, r = body(a, f, n), body(d, g, n)
    for i, j in zip(l, r, strict=True):
        print(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str} | {j.address:x} {j.bytes.hex()}')
        compare(i, j)
    if n == 363:
        chains.extend([l, r])
    print('raw unequal bytes', sum(x != y for x, y in zip(b[a-4096:a-4096+n], b[d-4096:d-4096+n])))
bad = next(i for i in chains[1] if i.mnemonic == 'call')
altered = bytearray(bad.bytes)
altered[1] ^= 1
try:
    compare(next(i for i in chains[0] if i.mnemonic == 'call'), next(md.disasm(altered, bad.address)))
except AssertionError:
    print('mutated call rejected')
else:
    raise AssertionError


def expected(ins, lead, tag, mask):
    # Follow the decoded equality branches. Each loop is summarized as one
    # range at its call site, with empty slices represented by null pointers.
    graph = {i.address: i for i in ins}
    pc = ins[0].address
    ids = []
    for _ in range(120):
        i = graph[pc]
        offset = pc-ins[0].address
        pc += i.size
        if i.mnemonic == 'cmp':
            op = i.operands[1]
            if op.type == cs.CS_OP_IMM:
                equal = {'cl': lead, 'rdx': tag, 'edx': tag & 0xffffffff}[i.reg_name(i.operands[0].reg)] == op.imm
            else:
                equal = False  # non-null ranges are populated in this fixture
        elif i.mnemonic == 'test':
            equal = not (mask & {'rbx': 1, 'r12': 4}[i.reg_name(i.operands[0].reg)])
        elif i.mnemonic == 'dec':
            equal = True
        elif i.mnemonic in ('je', 'jne'):
            if equal == (i.mnemonic == 'je'):
                pc = i.operands[0].imm
        elif i.mnemonic == 'call':
            ids.extend({0x53: [1], 0xdc: [2, 3], 0x104: [4] if mask & 2 else [], 0x14e: [3, 5]}[offset])
        elif i.mnemonic == 'ret':
            return ids
    raise AssertionError


cmd = 'cargo test --offline --locked --manifest-path src/node115-fees/Cargo.toml -q --test segments -- --nocapture'
print(cmd)
lines = set(subprocess.check_output(cmd.split(), text=True).splitlines())
for chain in chains:
    count = 0
    for lead in range(3):
        for tag in (0, 1, 2, 2**32+1, 2**32+2):
            for mask in range(8):
                ids = expected(chain, lead, tag, mask)
                carries = sum(sum(ids[:k]) > 4 for k in range(1, len(ids)+1))
                line = f'trace {lead} {tag} {mask} {ids} {2**64-1-max(0,4-sum(ids))} {carries}'
                assert line in lines, line
                count += 1
    print(hex(chain[0].address), count, '/120 traces matched')
