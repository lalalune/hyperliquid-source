"""Static replay from repository root. Only the authenticated #115 layout."""
import hashlib
from pathlib import Path
import re
import struct
import subprocess

import capstone as cs

data = Path("artifacts/node/115/hl-node").read_bytes()
sha = hashlib.sha256(data).hexdigest()
assert sha == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(sha, cs.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
slots = {a: dest for a, kind, dest in struct.iter_unpack("<QQq", data[0x6be8:0x6be8+0x163cc8])
         if kind == 8}
ranges = {0x2c766e0: 0x2c767c9, 0x421a520: 0x421a67b, 0x421a3c0: 0x421a51b,
          0x4228310: 0x4228578, 0x4228080: 0x4228309}
found = {}
with subprocess.Popen(["readelf", "-wf", "artifacts/node/115/hl-node"],
                      stdout=subprocess.PIPE, text=True) as proc:
    for line in proc.stdout:
        if " FDE " in line and " pc=" in line:
            start, end = (int(v, 16) for v in line.split(" pc=")[1].split(".."))
            if start in ranges:
                print(line.strip())
                found[start] = end
assert proc.returncode == 0 and found == ranges
keys = []
for start, end in ranges.items():
    parts = []
    for i in md.disasm(data[start-4096:end-4096], start):
        print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
        if i.mnemonic == "call" and i.disp:
            slot = i.address + i.size + i.disp
            print(f"  GOT {slot:x} -> {slots[slot]:x}")
        if i.mnemonic == "pcmpeqb":
            va = i.address + i.size + i.disp
            assert 0x430400 <= va <= 0xb9ea30
            part = data[va:va+16]
            print(f"  rodata {va:x} {part.hex()}")
            parts.append(part)
    assert i.address + i.size == end
    assert len(parts) == {0x421a520: 16, 0x421a3c0: 16, 0x4228310: 6}.get(start, 0)
    for tail, head in zip(parts[::2], parts[1::2]):
        assert tail[4:] == bytes(12)
        keys.append(head + tail[:4])
assert len(set(keys)) == 19
for key in keys:
    print("window", key.hex())
source = Path("src/node115-agent-erase-state/nonce/window.rs").read_text()
actual = bytes(int(x, 16) for x in re.findall(r"0x([a-f0-9]{2})\b", source))
assert actual == b"".join(keys)
print("matched 19/19 full addresses")
