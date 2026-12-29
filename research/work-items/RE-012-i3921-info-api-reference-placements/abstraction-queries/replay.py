"""Decode Linux node #115 flags, tag tables and serializer inputs offline."""
import contextlib
import io
import os
import runpy
from pathlib import Path

root = Path("research/work-items/RE-001-node115-integration-20261217/info-query-links")
with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
    v = runpy.run_path(str(root / "verify.py"))
assert out.getvalue() == (root / "routes.tsv").read_text(encoding="utf-8")
print(err.getvalue().splitlines()[-3:])
print(v["digest"])
for row in out.getvalue().splitlines():
    if row.split("\t")[1] in ("userAbstraction", "userDexAbstraction"):
        print(row)
ops = {}
for a, spans in {
    0x2a50320: [(0x2a50440,0x2a5047c),(0x2a5054e,0x2a505ab),(0x2a50674,0x2a506a1),(0x2a5082f,0x2a50844)],
    0x2a430d0: [(0x2a43224,0x2a43258),(0x2a432f7,0x2a4332b),(0x2a433fd,0x2a43433),(0x2a435cb,0x2a435e0)],
    0x2a8a600: [(0x2a8a65d,0x2a8a683),(0x2a8a6e0,0x2a8a75c)],
    0x2a929f0: [(0x2a929f0,0x2a92a3a)],
    0x2a8d380: [(0x2a8d380,0x2a8d3ca)],
    0x3d1e770: [(0x3d1e770,0x3d1e79b)],
    0x2ef6bd0: [(0x2ef6c19,0x2ef6c26)],
    0x2ede720: [(0x2ede720,0x2ede835)],
    0x2ef7ac0: [(0x2ef7ae9,0x2ef7b28)],
}.items():
    body = v["code"](a)
    end, digest = v["frames"][a]
    print("FDE",hex(a),hex(end),end-a,digest)
    for i in body:
        if any(lo <= i.address < hi for lo,hi in spans):
            ops[i.address] = i
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())

for slot, target in [(0x64e71a8,0x64fd9b0),(0x64fd9b0,0x3d1e770),
                     (0x6446f40,0x2a929f0),(0x6446f48,0x2a8d380)]:
    assert v["rel"][slot] == target
    print("RELATIVE", hex(slot), hex(target))
for site in (0x2a5044d,0x2a5055b,0x2a43233,0x2a43306):
    assert v["direct"](ops[site]) == 0x2a8a600
    assert ops[site+5].operands[1].mem.disp == 60

def imm(site):
    return ops[site].operands[-1].imm

def literal(site, length):
    addr = v["rip"](ops[site])
    data = v["read"](".rodata",addr,imm(length))
    print(hex(addr),data.hex(),data)
    return data.decode()

names = []
for start in v["table"](v["rip"](ops[0x2ede724]),5):
    pc = start
    while ops[pc].mnemonic != "lea":
        pc += ops[pc].size
    size = pc + ops[pc].size
    if ops[size].mnemonic == "jmp":
        size = imm(size)
    names.append('"'+literal(pc,size)+'"')
dex = [literal(0x2ef7b0c,0x2ef7b06),literal(0x2ef7b15,0x2ef7af2),literal(0x2ef7afd,0x2ef7af2)]
assert imm(0x2a50677) == imm(0x2a50698)
assert imm(0x2a43400) == imm(0x2a43428)
default = imm(0x3d1e790) & 255

def expected(mapping):
    for flags in range(4):
        for tag in range(5):
            for diff in range(21):
                t = tag if diff == 20 else default
                if t == imm(0x2a50456):
                    mode = imm(0x2a50592) if flags & 1 else imm(0x2a5045f)
                    short = 0
                else:
                    mode = imm(0x2a50592) if flags & 2 else (mapping >> (8*t)) & 255
                    short = 0 if flags & 2 else (imm(0x2a43400) >> (8*t)) & 255
                yield f"{flags} {tag} {diff} userAbstraction {names[mode]}"
                yield f"{flags} {tag} {diff} userDexAbstraction {dex[short]}"

rows = list(expected(imm(0x2a50677)))
for mode in ["debug","release"]:
    data = (Path(os.environ["CARGO_TARGET_DIR"])/mode/"results").read_bytes()
    assert data.decode().splitlines() == rows
    print(mode,len(rows),v["sha"](data))
bad = sum(a != b for a,b in zip(rows,expected(imm(0x2a50677)^1),strict=True))
assert bad > 0
print("flipped table bit mismatches",bad)
