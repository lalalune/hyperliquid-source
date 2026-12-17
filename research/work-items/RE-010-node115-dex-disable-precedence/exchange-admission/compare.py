import hashlib
import subprocess
import sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, __version__

print("capstone", __version__)
decoder = Cs(CS_ARCH_X86, CS_MODE_64)
decoder.detail = True
with open(sys.argv[1], "rb") as f:
    f.seek(0x2c46bc7 - 0x1000)
    block = {i.address: i for i in decoder.disasm(f.read(0x2e), 0x2c46bc7)}

def field(va):
    ins = block[va]
    op = ins.operands[1]
    assert ins.reg_name(op.mem.base) == "rdx"
    return slice(op.mem.disp, op.mem.disp + op.size)

low, high, kind, flag = map(field, (0x2c46bd1, 0x2c46bc7, 0x2c46bdd, 0x2c46be5))
print(low, high, kind, flag)
rows = []
for k in range(4):
    for f in range(256):
        row = bytearray([0xed]) * 0x42af
        row[kind], row[flag] = bytes([k]), bytes([f])
        row[low] = bytes((f + n) % 256 for n in range(8))
        row[high] = bytes((k + n) % 256 for n in range(4))
        rows.append(row)
raw = subprocess.check_output([sys.argv[2]], input=b"".join(rows))
assert len(raw) == len(rows) * 14
for name, fields in [('target', (flag, kind, low, high)), ('swap', (kind, flag, low, high)),
                     ('shift', (flag, kind, low, slice(high.start+1, high.stop+1)))]:
    a, b, c, d = fields
    mismatches = sum(raw[14*i:14*i+14] != bytes([any(r[a])])+r[b]+r[c]+r[d]
                     for i, r in enumerate(rows))
    print(name, "mismatches", mismatches, "of", len(rows), hashlib.sha256(raw).hexdigest())
    assert (mismatches == 0) == (name == 'target')
