"""Verify the complete packed deadline and its four relocations."""
import json
import re
import hashlib
from pathlib import Path
import struct
import subprocess
import sys

tmp = Path(sys.argv[1])
elf = sys.argv[2]
loads = []
for line in subprocess.check_output(["readelf", "-lW", elf], text=True).splitlines():
    if line.strip().startswith("LOAD "):
        loads.append(tuple(int(x, 16) for x in line.split()[1:5]))


def read(addr, size):
    for offset, base, _, length in loads:
        if base <= addr and addr + size <= base + length:
            with open(elf, "rb") as f:
                f.seek(offset + addr - base)
                return f.read(size)
    raise ValueError(addr)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def output(*args):
    return subprocess.check_output(args, text=True)


base = 0x3d66200
body = (tmp / "body").read_bytes()
target = read(base, 286)
data = (tmp / "data").read_bytes()
assert len(body) == len(target) == 286
assert data == read(0x4679d0, 12)
assert re.search(r'\s286 FUNC .* deadline$', output("readelf", "-sW", tmp / "one.o"), re.M)
relative = {}
for line in output("readelf", "-rW", elf).splitlines():
    if "R_X86_64_RELATIVE " in line:
        fields = line.split()
        relative[int(fields[0], 16)] = int(fields[3], 16)
assert relative[0x64e7e88] == base
windows = json.loads(Path("research/byte-windows.json").read_text(encoding="utf-8"))["windows"]
spec = [
    (0x1b, "profile_duration", 0x64e0f70, 0x15ed960),
    (0x76, "overflowing_add_signed", 0x64e0f78, 0x162a9a0),
    (0xe1, "add_days", 0x64e0aa0, 0x16290d0),
    (0x102, ".rodata.", 0x4679d0, None),
]
rows = [line.split() for line in output("readelf", "-rW", tmp / "one.o").split("\n\n")[0].splitlines()
        if "R_X86_64_" in line]
resolved = bytearray(body)
edges = []
for row, (off, name, dest, callee) in zip(rows, spec, strict=True):
    pos, _, kind, value, symbol, sign, addend = row
    assert int(pos, 16) == off and int(value, 16) == 0 and name in symbol
    assert sign == "-" and addend == "4" and body[off:off+4] == bytes(4)
    edge = dict(offset=off, label=name, kind=kind, destination=hex(dest), addend=-4)
    if callee:
        assert kind == "R_X86_64_GOTPCREL" and relative[dest] == callee
        assert body[off-2:off] == b"\xff\x15"
        lib = "libduration.rlib" if name == "profile_duration" else "libchrono.rlib"
        dump = output("objdump", "-s", "-j", ".text." + symbol, tmp / lib)
        raw = b"".join(bytes.fromhex(line[6:41]) for line in dump.splitlines()
                       if re.match(r"^ [0-9a-f]{4} ", line))
        window, = [w for w in windows if w["start"] == callee]
        assert len(raw) == window["end"] - callee
        print(name, len(raw), sha(raw), window["source"]["body_sha256"])
        assert sha(raw) == window["source"]["body_sha256"]
        edge.update(callee=hex(callee), registered_dependency=window["id"],
                    compiler_body_sha256=sha(raw))
    else:
        assert kind == "R_X86_64_PC32"
        edge.update(compiler_data_hex=data.hex())
    struct.pack_into("<i", resolved, off, dest - (base + off + 4))
    edges.append(edge)
print("target", target.hex())
print("raw mismatch offsets", [i for i in range(286) if body[i] != target[i]])
assert resolved == target
for offset in [0, 0x1b, 0x76, 0xe1, 0x102, 285]:
    corrupt = resolved.copy()
    corrupt[offset] ^= 1
    assert corrupt != target
    print("rejected changed byte", hex(offset))
record = dict(label="staking packed cooldown deadline", component="staking",
              target_sha256=sha(Path(elf).read_bytes()), va=hex(base), size=len(body),
              source_sha256=sha((tmp / "deadline.rs").read_bytes()),
              compiler_body_sha256=sha(body), target_body_sha256=sha(target),
              compiler_hex=body.hex(), raw_equal=body == target,
              raw_equal_bytes=sum(a == b for a, b in zip(body, target)),
              resolved_equal_bytes=len(body), relocations=edges)
(tmp / "candidate.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
print("raw", record["raw_equal_bytes"], "resolved", len(body))
