"""Compare the tree search geometry in the full row closure and compiled lookup."""
from pathlib import Path
import runpy

if not __debug__:
    raise SystemExit("assertions required")
shared = runpy.run_path(str(Path(__file__).resolve().parents[1]/'collector-last-row/check.py'))
base = 0x5a327a0
raw = shared['target'](base, 0x5a329d8, [0x5b80ee9, 0x5b80fea])
body, rel = shared['build']('6lookup')
assert (body, rel) == shared['build']('6lookup')
assert 'memcmp-' in rel and '6locate' in rel
md = shared['MD']


def geometry(code, origin, offsets):
    ops = {op.address-origin: op for op in md.disasm(code, origin)}
    def operand(i):
        return ops[offsets[i]].op_str
    assert [ops[i].mnemonic for i in offsets] == [
        'jno', 'lea', 'movzx', 'lea', 'mov', 'add', 'mov', 'shl']
    assert '*8 +' in operand(6)
    return tuple(int(operand(i).split()[-1].rstrip(']'), 0) for i in range(1, 8))


target_offsets = [0x23, 0x4b, 0x52, 0x85, 0x89, 0xa0, 0xde, 0x123]
source_offsets = [0x20, 0x48, 0x4f, 0x85, 0x89, 0xa0, 0xda, 0x113]
expected = geometry(raw, base, target_offsets)
assert expected == (0x480, 0x55e, 20, 20, 104, 0x560, 7)
assert geometry(body, 0, source_offsets) == expected
for op in md.disasm(body, 0):
    print(hex(op.address), op.bytes.hex(), (op.mnemonic+' '+op.op_str).rstrip())
for idx in range(1, 8):
    op = next(md.disasm(body[source_offsets[idx]:], 0))
    altered = bytearray(body)
    altered[source_offsets[idx]+op.size-1] ^= 1
    assert geometry(altered, 0, source_offsets) != expected
print('geometry', expected, '7/7 corrupt fields rejected')
print('full lengths', len(body), len(raw), 'unequal, no normalization')
