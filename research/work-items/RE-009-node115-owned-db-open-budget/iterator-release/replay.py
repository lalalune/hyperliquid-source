"""RE-009 #115 pending family iterator. Static ELF plus synthetic Rust only."""
import contextlib
import io
import json
import re
import runpy
import struct
import subprocess as sp
import tempfile
from pathlib import Path

assert __debug__
q = Path(__file__).resolve().parent
with contextlib.redirect_stdout(io.StringIO()):
    r = runpy.run_path(str(q.parent / "retained-options/replay.py"))
extent, fde, slots, sha, cs = (r[k] for k in ("extent", "fde", "slots", "sha", "cs"))
digest = sha(r["raw"])
print("RE-009 node115", digest, "capstone", cs.__version__)
for tool in ("rustc", "objdump", "ar"):
    print(sp.check_output([tool, "--version"], text=True).splitlines()[0])
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
start = 0x5c3f100
target = extent(start)
instructions = {}
for a in (start, 0x5c3f1b0, 0x5c409d0):
    body = extent(a)
    print("FDE", hex(a), list(map(hex, fde[a])), sha(body))
    ins = list(md.disasm(body, a))
    assert sum(i.size for i in ins) == len(body)
    for i in ins:
        v = i.address
        instructions[v] = i
        if (a == start or 0x5c3f29f <= v < 0x5c3f32f or 0x5c3f69d <= v < 0x5c3f6b1
                or 0x5c3f9f1 <= v < 0x5c3fa28 or 0x5c40a90 <= v < 0x5c40ace):
            print(f"{v:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
for site in (0x5c3f6ac, 0x5c3fa19):
    assert instructions[site].mnemonic == "call" and instructions[site].operands[0].imm == start
    assert instructions[site-5].op_str == "rdi, [rsp + 0x30]"
assert instructions[0x5c40ac9].operands[0].imm == 0x5c3f1b0
assert instructions[0x5c3fa21].operands[0].imm == 0x63f0a50
assert (slots[0x64e20a0], slots[0x64df4a0]) == (0x5d343c0, 0x635de30)
assert instructions[0x5c3f17c].mnemonic == "jge"
assert instructions[0x5c3f17c].operands[0].imm == 0x5c3f188
stride = instructions[0x5c3f137].operands[1].imm
threshold = instructions[0x5c3f16f].operands[1].imm
empty = instructions[0x5c40a97].operands[1].imm
assert stride == 1 << instructions[0x5c3f119].operands[1].imm == 32
assert empty == -(1 << 63)+1 and threshold == empty+1
assert instructions[0x5c3f130].operands[1].mem.disp == instructions[0x5c3f199].operands[1].mem.disp == 24

rust = ["rustc", "--edition=2021", "-Coverflow-checks=yes"]
def compile_release(tmp, units):
    sp.run(rust + ["-O", "--crate-type=rlib", f"-Ccodegen-units={units}",
                   q/"release.rs", "-o", tmp/"librelease.rlib"], check=True)
    sp.run(["ar", "x", "librelease.rlib"], cwd=tmp, check=True)
    matches = []
    for obj in sorted(tmp.glob("*.o")):
        listing = sp.check_output(["objdump", "-r", obj], text=True)
        if "FOR [.text.release]:" not in listing:
            continue
        block = listing.split("FOR [.text.release]:")[1].split("\n\n")[0]
        rels = re.findall(r"^([0-9a-f]+)\s+R_X86_64_GOTPCREL\s+(\w+)-0x0000000000000004$", block, re.M)
        sp.run(["objcopy", "-O", "binary", "-j", ".text.release", obj, tmp/"raw"], check=True)
        matches.append(((tmp/"raw").read_bytes(), rels, block))
    (result,) = matches
    return result

for units in (1, 16):
    with tempfile.TemporaryDirectory(dir="work") as t:
        body, rels, block = compile_release(Path(t), units)
    print("units", units, "bytes", len(body), sha(body), body.hex())
    print(block.rstrip())
    if units == 1:
        assert len(body) == 215 != len(target)
        continue
    assert len(body) == len(target) == 172
    assert len(rels) == block.count("R_X86_64_") == 5
    bindings = []
    placed = bytearray(body)
    for k, sym in rels:
        k = int(k, 16)
        slot = {"destroy": 0x64e20a0, "sdallocx": 0x64df4a0}[sym]
        assert body[k:k+4] == bytes(4)
        struct.pack_into("<i", placed, k, slot-start-k-4)
        bindings.append(dict(offset=k, kind="GOTPCREL", width=4, addend=-4,
                             symbol=sym, destination=hex(slot), resolves=hex(slots[slot])))
    assert placed == target
    for k in [0, 0x1c, 0x71, 0x7c, 0xab] + [b["offset"] for b in bindings]:
        damaged = bytearray(target)
        damaged[k] ^= 1
        assert placed != damaged
        print("rejected target flip", k)
    print("placement", json.dumps(dict(label="family pair Peekable release", va=hex(start),
          size=len(body), node_sha256=digest, dependency="rust-core", compiler_hex=body.hex(),
          source_sha256=sha(body), target_sha256=sha(target), relocations=bindings,
          raw_differences=[i for i,(x,y) in enumerate(zip(body,target)) if x != y],
          placed_equal=True), sort_keys=True))

requests, expected = [], []
for n in [*range(15), 20, 21, 32]:
    for front in range(n+1):
        for back in range(n-front+1):
            for peeks in (0, 1, 3):
                for extra in (0, 7):
                    requests.append(f"{n} {front} {back} {peeks} {extra}")
                    line = "".join(f" {h}" for h in range(1, front+1))
                    line += "".join(f" {n-i}" for i in range(back)) + " |"
                    cursor, end = front*stride, (n-back)*stride
                    tag = empty
                    if peeks:
                        tag = empty-1
                        if cursor != end:
                            pending = cursor//stride+1
                            tag = 0 if pending % 2 == 0 else 8
                            cursor += stride
                    while cursor < end:
                        line += f" {cursor//stride+1}"
                        cursor += stride
                    if tag >= threshold:
                        line += f" {pending}"
                    expected.append(line)
payload = ("\n".join(requests)+"\n").encode()
print("cases", len(requests), sha(payload))
with tempfile.TemporaryDirectory(dir="work") as t:
    exe = Path(t)/"probe"
    for level in (0, 3):
        sp.run(rust + ["--cfg", "probe", f"-Copt-level={level}", q/"release.rs", "-o", exe], check=True)
        output = sp.check_output([exe], input=payload)
        assert output.decode().splitlines() == expected
        print("matched", level, len(expected), sha(output))
