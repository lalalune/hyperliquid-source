"""RE-010 #3920. Read only the authenticated ELF and retained comparisons."""
import hashlib
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

import capstone

if not __debug__:
    raise SystemExit("assertions required")
elf = Path("artifacts/node/115/hl-node")
sha = lambda buf: hashlib.sha256(buf).hexdigest()
data = elf.read_bytes()
assert sha(data) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-010 #3920 node115", sha(data), sys.version.split()[0], capstone.__version__)
print(subprocess.check_output(["readelf", "-v"], text=True).splitlines()[0])
frames = subprocess.check_output(["readelf", "-wf", elf], text=True)
fdes = {int(a, 16): int(b, 16) for a, b in re.findall(r"FDE .*pc=(\w+)\.\.(\w+)", frames)}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def body(a, n):
    assert fdes[a] == a+n
    raw = data[a-4096:a-4096+n]
    ins = list(md.disasm(raw, a))
    assert sum(i.size for i in ins) == n
    print("FDE", hex(a), hex(a+n), sha(raw))
    return raw, ins


def edges(ins):
    out = {}
    for i in ins:
        for op in i.operands:
            if op.type == capstone.CS_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                out[i.address+i.disp_offset] = i.address+i.size+op.mem.disp
            elif i.mnemonic == "call" and op.type == capstone.CS_OP_IMM:
                out[i.address+i.imm_offset] = op.imm
    return out


# Independent source-built dependency windows, including both removal clones.
windows = {w["start"]: w for w in json.loads(Path("research/byte-windows.json").read_bytes())["windows"]
           if w["target"] == "node115"}
for a, n in [(0x243fb20, 273), (0x51d6a30, 273), (0x1d5e4a0, 485),
             (0x5c87d50, 540), (0x1680c30, 82), (0x1680cab, 20)]:
    w = windows[a]
    s = w["source"]
    raw, ins = body(a, n)
    assert s["length"] == n and w["end"] == a+n
    assert sha(raw) == s["body_sha256"]
    assert Path(s["path"]).read_bytes()[s["offset"]:s["offset"]+n] == raw
    print("source equal", w["id"])
    if n == 273:
        tracking = {0x243fb20: 0x1d5e4a0, 0x51d6a30: 0x4d2fe70}[a]
        assert edges(ins)[a+0x99] == tracking and fdes[tracking] == tracking+485
        for i in ins:
            if i.mnemonic in ("call", "dec", "ret") or i.address-a in (0xdb, 0xe3):
                print(hex(i.address), i.bytes.hex(), f"{i.mnemonic} {i.op_str}".rstrip())

prior = Path("research/work-items/RE-001-i3920-hip3-check-and-subdeployers")
rows = json.loads((prior/"records.json").read_bytes())["records"]
assert edges(md.disasm(data[0x2c49a56:0x2c49a5b], 0x2c4aa56)) == {0x2c4aa57: 0x2bee530}
for a, remove in [(0x2bee530, 0x243fb20), (0x54c9810, 0x51d6a30), (0x54c9950, 0x51d6a30)]:
    raw, ins = body(a, 308)
    row = next(r for r in rows if r["start"] == a)
    expected = [0x44e0810, remove, 0x64f01d8, 0x64f01c0, 0x64f01d8, 0x63fe250,
                0x63fe278, 0x64df9f0, 0x7d3212, 0x648c5f8, 0x648b9a8,
                0x64df6a0, 0x44e0810, 0x63f0a50, 0x64df4c0]
    rel = row["relocations"]
    plan = {a+r["offset"]: v for r, v in zip(rel, expected, strict=True)}
    assert edges(ins) == plan
    for i in ins:
        if a == 0x2bee530 or edges([i]):
            print(hex(i.address), i.bytes.hex(), f"{i.mnemonic} {i.op_str}".rstrip())
    for off in plan:
        bad = bytearray(raw)
        bad[off-a] ^= 1
        assert edges(md.disasm(bytes(bad), a)) != plan
    delta = rel[2]["addend"]-rel[3]["addend"]
    assert delta == 8 and expected[2]-expected[3] == 24
    print("15/15 operands bound, 15/15 mutations rejected, prior lazy offset", delta, "target", 24)

# .rela.dyn file interval for this digest. Do not interpret zero pre-link pointers.
rela = {p: v for p, t, v in struct.iter_unpack("<QQq", data[0x6be8:0x16a8b0]) if t == 8}
for slot, dest in [(0x64f01c0, 0x1568de0), (0x63fe268, 0x1568980), (0x63fe270, 0x155fd80),
                   (0x63fe278, 0x44e31f), (0x648b9a8, 0x434c18), (0x648c5f8, 0x44e0810),
                   (0x648c610, 0x46ef6d0), (0x64df9f0, 0x5c87d50), (0x64df6a0, 0x1680c30),
                   (0x64df4c0, 0x1680cab)]:
    assert rela[slot] == dest
    print("RELATIVE", hex(slot), hex(dest))
for a, fmt, fields in [(0x648c600, "QQ", (112, 16)), (0x63fe258, "QQ", (8, 8)),
                       (0x648b9b0, "QII", (37, 17, 33)), (0x63fe280, "QII", (76, 219, 20)),
                       (0x64f01d8, "I", (3,))]:
    off = a-(0x3000 if a == 0x64f01d8 else 0x2000)
    assert struct.unpack_from("<"+fmt, data, off) == fields
    print(hex(a), fields)
assert data[0x7d3212:0x7d3212+43] == b"called `Result::unwrap()` on an `Err` value"
assert data[0x434c18:0x434c18+37].endswith(b"dex_registry/clearinghouses.rs")
plt = subprocess.check_output(["objdump", "-d", "--start-address=0x63f0a50",
                               "--stop-address=0x63f0a56", elf], text=True)
assert "_Unwind_Resume@plt" in plt and "64ee178" in plt
print(plt.strip())
