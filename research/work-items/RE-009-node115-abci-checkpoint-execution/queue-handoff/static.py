"""Decode the post-block checkpoint send, push return and failure boundaries."""
from hashlib import sha256
from pathlib import Path
import struct
import sys

import capstone

sys.path.insert(0, "tools")
from elf_index import unwind_index
from fde_extents import eh_frame_records, uleb

if not __debug__:
    raise RuntimeError("assertions must be enabled")
image = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(image).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("Linux x86-64 #115", digest, "Capstone", capstone.__version__)
sections, index = unwind_index(image)
starts = {(r["start"], r["fde"]) for r in index}
extents = {r["start"]: r for r in eh_frame_records(image, sections)[1]}
sections = {s["name"]: s for s in sections}


def data(name):
    s = sections[name]
    return image[s["offset"]:s["offset"] + s["size"]]


decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True
text = data(".text")
ins = {}
for start, end in [(0x59ec200, 0x59ed8e5), (0x5a6db30, 0x5a6dd2f),
                   (0x581a4f0, 0x581a6db), (0x5c9b050, 0x5c9b059),
                   (0x5c9fd70, 0x5c9fd7a), (0x5a4f110, 0x5a4f140)]:
    frame = extents[start]
    assert frame["end"] == end and (start, frame["fde"]) in starts
    off = start - sections[".text"]["address"]
    assert 0 <= off <= len(text) - (end - start)
    raw = text[off:off + end - start]
    decoded = list(decoder.disasm(raw, start))
    assert sum(i.size for i in decoded) == len(raw)
    ins.update({i.address: i for i in decoded})
    print("FDE", hex(start), hex(end), sha256(raw).hexdigest())

for site, dest in [(0x59ec817, 0x5a6db30), (0x5a6dc22, 0x5a6dca3),
                   (0x5a6dc28, 0x5a6dcfb), (0x5a6dc3b, 0x5a6dc20),
                   (0x5a6dc49, 0x581a4f0), (0x5a6dc70, 0x5a6dc60),
                   (0x5a6dc75, 0x5a6dca8), (0x5a6dc9c, 0x5a6dca8),
                   (0x5a6dd22, 0x5a4f110), (0x5c9b054, 0x5c9fd70)]:
    assert ins[site].operands[0].imm == dest

relas = {a: (kind, value) for a, kind, value in struct.iter_unpack("<QQq", data(".rela.dyn"))}
for site, slot, dest in [(0x581a6c8, 0x64df490, 0x141e251),
                         (0x581a6d5, 0x64df520, 0x1681da0),
                         (0x5a6dcfb, 0x64e02e8, 0x5c9b050)]:
    i = ins[site]
    assert i.mnemonic == "call" and site + i.size + i.disp == slot and relas[slot] == (8, dest)
    print("RELATIVE", hex(site), hex(slot), hex(dest))
i = ins[0x5c9fd74]
slot = i.address + i.size + i.disp
info, addend = relas[slot]
assert slot == 0x64ec518 and info & 0xffffffff == 6 and addend == 0
name = struct.unpack_from("<I", data(".dynsym"), 24 * (info >> 32))[0]
assert data(".dynstr")[name:].split(b"\0", 1)[0] == b"abort"
print("GLOB_DAT", hex(i.address), hex(slot), "abort")

# Omitted LPStart and type table, ULEB128 call-site records.
lsda = extents[0x5a6db30]["lsda"]
at = lsda - sections[".gcc_except_table"]["address"]
table = data(".gcc_except_table")[at:at + 16]
assert table[:4] == bytes.fromhex("ffff010c")
fields = []
pos = 4
while pos < len(table):
    value, pos = uleb(table, pos, len(table))
    fields.append(value)
assert fields == [0x114, 0xd6, 0x1ec, 0, 0x1ea, 0x15, 0, 0]
print("LSDA", hex(lsda), table.hex(), "0x5a6dc44..0x5a6dd1a cleanup 0x5a6dd1c")

windows = [(0x59ec801, 0x59ec82a), (0x5a6db3f, 0x5a6db8b),
           (0x5a6dbc0, 0x5a6dd2f), (0x581a4fb, 0x581a510),
           (0x581a56d, 0x581a58b), (0x581a67c, 0x581a6db),
           (0x5c9b050, 0x5c9b059), (0x5c9fd70, 0x5c9fd7a),
           (0x5a4f110, 0x5a4f140)]
for va, i in ins.items():
    if any(start <= va < end for start, end in windows):
        print(f"{va:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
