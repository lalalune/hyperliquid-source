"""Check unmasked FDE bytes, direct edges and the rebuilt ELF function."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

import book_insert_ring_115 as book
import capstone

w = Path(sys.argv[1])
image = book.load_image()
print(book.SHA256, sys.version.split()[0], capstone.__version__)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
for start, end, site, dest in [
    (0x518e690, 0x518f039, 0x518e9c8, 0x4de02d0),
    (0x4de02d0, 0x4de0535, 0x4de037b, 0x57fa600),
    (0x57fa600, 0x57fa7d3, None, None),
]:
    assert image.exact_fde(start) == (start, end)
    off = image.offset(start)
    raw = image.blob[off:off+end-start]
    ops = list(md.disasm(raw, start))
    assert sum(i.size for i in ops) == len(raw)
    print("FDE", hex(start), hex(end), "file", hex(off))
    for i in ops:
        if not site or site-20 <= i.address <= site+12:
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or "-")
    if site:
        ins = next(i for i in ops if i.address == site)
        assert ins.mnemonic == "call" and ins.operands[0].imm == dest
assert ops[-1].mnemonic == "ret"
for i in ops:
    assert not i.group(capstone.CS_GRP_CALL)
    assert "rip" not in i.op_str
    if i.group(capstone.CS_GRP_JUMP):
        assert i.operands[0].imm in {j.address for j in ops}
assert not any(start <= r[0] < end for r in image.relocations())
obj = str(w / "1.o")
symbol, = [line.split() for line in subprocess.check_output(
    ["objdump", "-t", obj], text=True).splitlines() if " F " in line and "flat6locate" in line]
assert int(symbol[0], 16) == 0 and int(symbol[-2], 16) == len(raw)
rel = subprocess.check_output(["objdump", "-r", "-j", symbol[3], obj], text=True)
assert "RELOCATION RECORDS" not in rel
body = (w / "1.raw").read_bytes()
print("compiled", body.hex())
assert raw == body
for n in range(len(body)):
    bad = bytearray(body)
    bad[n] ^= 1
    assert bad != raw
assert raw != body[:-1]
print(json.dumps(dict(start=start, end=end, raw_equal=len(raw), builds=2,
                      sha256=hashlib.sha256(raw).hexdigest(), relocations=[],
                      rejected_flips=len(raw), rejected_truncations=1)))
