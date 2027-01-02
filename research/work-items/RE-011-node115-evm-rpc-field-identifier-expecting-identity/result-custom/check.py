"""Rebuild the untagged failure branch and resolve compiler GOT references."""
import json
import re
import sys
from pathlib import Path
from subprocess import check_output
from tempfile import TemporaryDirectory

sys.dont_write_bytecode = True
folder = Path(__file__).resolve().parent
sys.path.insert(0, str(folder.parent / "raw-syntax"))
from replay import b, decode, show, src, target, sha

def run(*args):
    return check_output(args, text=True)

for tool in ("nm", "objdump", "objcopy"):
    print(run(tool, "--version").splitlines()[0])
for path in [folder/"probe.rs", src/"raw_result.rs", src/"untagged.rs", src/"raw_custom.rs"]:
    print(path.name, sha(path.read_bytes()))

caller = decode(0x1751380, 0x17514d6)
for i in caller.values():
    if 0x1751406 <= i.address <= 0x1751464:
        show(i)
a, z = 0x17421f0, 0x174226b
assert caller[0x1751458].operands[0].imm == a
for addr in (0x1751422, 0x1751440):
    i = caller[addr]
    assert i.mnemonic == "jne" and i.operands[0].imm == 0x1751466
i = caller[0x175144c]
addr = i.address + i.size + i.disp
length = caller[0x1751453].operands[-1].imm
assert (addr, length) == (0x480c41, 61)
literal = b[addr:addr+length]
print(hex(addr), literal)
ins = decode(a, z)
for i in ins.values():
    show(i)
ref = b[a-4096:z-4096]
# External bindings also used in raw-owned. Read no displacements from ref.
bindings = {"handle_error": (0x64df498, 0x141e264),
            "malloc": (0x64df480, 0x6355830),
            "memcpy": (0x64df508, "memcpy@GLIBC_2.14"),
            "from_rendered": (0x64e14f0, 0x5c53f00)}
rels = run("readelf", "-rW", target).splitlines()
for slot, dest in bindings.values():
    row, = (r for r in rels if r.startswith(f"{slot:016x} "))
    print(row)
    if isinstance(dest, int):
        assert "RELATIVE" in row and int(row.split()[-1], 16) == dest
    else:
        assert "GLOB_DAT" in row and dest in row

def build(t):
    lib = t/"libresult.rlib"
    run("rustc", "--edition=2021", "-O", "--crate-name", "result", "--crate-type", "rlib",
        "-Ccodegen-units=16", "-Cembed-bitcode=yes", src/"raw_result.rs", "-o", lib)
    run("rustc", "--edition=2021", "-O", "-Clto=thin", "-Csave-temps", "--extern",
        f"result={lib}", folder/"probe.rs", "-o", t/"probe")
    actual = run(t/"probe").encode()
    assert actual == literal+b"\n" and actual != literal[:-1]+b"!\n"
    print("8 outcomes, 3 ownership/suffix cases, corrupted literal rejected", actual)
    obj, = (o for o in sorted(t.glob("probe*result*.o")) if "9from_text" in run("nm","--defined-only",o))
    off,size,_,sym = next(r.split() for r in run("nm","-S",obj).splitlines() if "9from_text" in r)
    run("objcopy","--dump-section",f".text.{sym}={t/'part'}",obj,t/"copy")
    raw = (t/"part").read_bytes()
    assert int(off,16)==0 and len(raw)==int(size,16)==z-a
    dis = run("objdump","-dr",obj).split("<"+sym+">:\n")[1].split("\n\n")[0]
    print(sym, dis, sep="\n")
    records = []
    placed = bytearray(raw)
    for offset, symbol in re.findall(r'([0-9a-f]+): R_X86_64_GOTPCREL\s+(\S+)-0x4',dis):
        key, = (key for key in bindings if key in symbol)
        slot, dest = bindings[key]
        pos = int(offset,16)
        assert raw[pos-2:pos+4] == bytes.fromhex("ff1500000000")
        disp = slot - (a + pos + 4)
        placed[pos:pos+4] = disp.to_bytes(4,"little",signed=True)
        records.append(dict(offset=pos,symbol=symbol,slot=slot,target=dest,addend=-4,
                            kind="R_X86_64_GOTPCREL",displacement=disp))
    assert len(records)==5 and placed==ref
    for rec in records:
        bad = placed.copy()
        p = rec["offset"]
        bad[p:p+4] = (rec["displacement"]+8).to_bytes(4,"little",signed=True)
        assert bad != ref
    print("rejected five displaced slots")
    return dict(start=a,end=z,source_offset=0,source_body_sha256=sha(placed),source="placed.hex",
                target=sha(b),target_body_sha256=sha(ref),compiler_hex=raw.hex(),
                raw_equal=sum(x==y for x,y in zip(raw,ref)),placed_equal=len(ref),
                relocations=records), placed.hex()

runs = []
for _ in range(2):
    with TemporaryDirectory(dir="work") as tmp:
        runs.append(build(Path(tmp)))
assert runs[0]==runs[1]
print(json.dumps(runs[0][0],sort_keys=True))
print(runs[0][1])
