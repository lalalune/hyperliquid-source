"""RE-011 #115. Read-only ELF replay. MIT."""
import runpy
import struct
import subprocess
from pathlib import Path
from hashlib import sha256

base = Path(__file__).resolve().parent
ctx = runpy.run_path(str(base.parent / "single-hash-arrays/replay.py"))
node, decoder, ends, offset = (ctx[k] for k in ("node", "decoder", "ends", "offset"))
sections = ctx["sections"](node)
ro = next(s for s in sections if s["name"] == ".rodata")
table = 0x5cf158
for key, expected in zip("[fnt{", (0x1d77256, 0x1d77018, 0x1d7718b, 0x1d77117, 0x1d7724d)):
    at = table + ro["offset"] - ro["address"] + (ord(key) - 91) * 4
    raw = node[at:at+4]
    if table + struct.unpack("<i", raw)[0] != expected:
        raise ValueError(key)
    print(key, hex(table), raw.hex(), hex(expected))
for line in subprocess.check_output(["readelf", "-rW", "artifacts/node/115/hl-node"], text=True).splitlines():
    if line.startswith("00000000064e08f8 "):
        if line.split()[2:] != ["R_X86_64_RELATIVE", "5c56b60"]:
            raise ValueError(line)
        print(line)
        break
else:
    raise ValueError("missing string reader")
ranges = {
    0x1dbe700: (0x1dbe77d, 0x1dbe805),
    0x26944d0: (0x269454e, 0x26945f9),
    0x1df1480: (0x1df1523, 0x1df15fe),
    0x1d76380: (0x1d76380, 0x1d764a0),
    0x1d76fd0: (0x1d76fd0, 0x1d772d7),
    0x5c56b60: (0x5c56c57, 0x5c56d06),
    0x2cf8390: (0x2cf8390, 0x2cf83ca),
    0x1d77b20: (0x1d77b20, 0x1d77b4e),
    0x298e150: (0x298e285, 0x298e2ef),
    0x1d77cf0: (0x1d77cf0, 0x1d77de3),
}
checks = {0x2694571:'jne 0x26945f2', 0x1df1556:'call 0x1d76fd0',
          0x1d77092:'add rcx, 5', 0x1d77170:'add rcx, 4', 0x1d771d4:'add rcx, 4',
          0x1d77d9e:'cmp r9d, 0x5d', 0x1d77db7:'jne 0x1d77dce',
          0x298e2c3:'jne 0x298e6b4', 0x1dbe799:'cmp r11b, 0x2c'}
for start, (lo, hi) in ranges.items():
    end = ends[start]
    data = node[offset+start:offset+end]
    print(hex(start), hex(end), sha256(data).hexdigest())
    cursor = start
    for i in decoder.disasm(data, start):
        cursor += i.size
        if lo <= i.address < hi:
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or '-')
        if i.address in checks:
            expected = checks.pop(i.address)
            for delta in (0, 1):
                buf = bytearray(i.bytes)
                buf[-1] ^= delta
                op = next(decoder.disasm(buf, i.address), None)
                if bool(op and f"{op.mnemonic} {op.op_str}" == expected) != (delta == 0):
                    raise ValueError(hex(i.address))
    if cursor != end:
        raise ValueError(hex(cursor))
if checks:
    raise ValueError(checks)
print("PASS 9 additional instruction mutations rejected")
