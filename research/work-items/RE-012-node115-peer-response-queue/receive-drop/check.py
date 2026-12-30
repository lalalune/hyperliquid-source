"""Rebuild two drop bodies, apply only ELF relocations and compare complete FDEs."""
import json
import re
import struct
import subprocess
import sys
import tempfile
from hashlib import sha256
from pathlib import Path

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / "draw"))
from check import frame, decode, controls, node, span, digest

outer = here.parent / "queue-timeout-drop/outer.rs"
program = outer.read_bytes() + (here/"read.rs").read_bytes()
bodies = {"Stage5": (0x2c91ef0, 0x2c91f7d), "Stage3": (0x2c92940, 0x2c929cd)}
sections_by_stage = {"Stage5":"..Read$LT$232_", "Stage3":"..Read$LT$264_"}
targets = {
    "release_inner": ("PLT32", 0x2ca4090),
    "release_timer": ("PLT32", 0x2ca0790),
    "..Deadline$": ("PLT32", 0x2c8b730),
    "_Unwind_Resume": ("PLT32", 0x63f0a50),
    "other": ("GOTPCREL", 0x64dfdc8),
    "zero": ("GOTPCREL", 0x64dfdb8),
    "panic_in_cleanup": ("GOTPCREL", 0x64df4c0),
}
def run(*args):
    return subprocess.check_output(args, text=True)

def hash_of(data):
    return sha256(data).hexdigest()

for lo, hi in [*bodies.values(), (0x2c870b0,0x2c8712c),(0x2c8b730,0x2c8b790), (0x2cc1120, 0x2cc971b),
               (0x2ca4090, 0x2ca427d), (0x2ca0790, 0x2ca0818)]:
    frame(lo, hi)
ops = decode([(0x2cc5313, 0x2cc5321), *bodies.values(), (0x2c870b0,0x2c8712c),(0x2c8b730,0x2c8b790), (0x2ca4090, 0x2ca427d)])
pins = {0x2cc5316:"call 0x2c870b0", 0x2c870bb:"call 0x2ca4090",
        0x2c870f7:"jmp 0x2ca0790", 0x2c87106:"call 0x2ca0790",
        0x2c87119:"call 0x2c8b730", 0x2c8b76e:"jmp 0x2ca0790",
        0x2c8b77d:"call 0x2ca0790", 0x2ca40cb:"jmp 0x2caaf60",
        0x2ca40fd:"call 0x2c92940", 0x2ca4186:"call 0x2c91ef0",
        0x2ca41b4:"call 0x2c9d280", 0x2ca40e7:"je 0x2ca417f",
        0x2ca40f0:"jne 0x2ca41ad", 0x2ca40d7:"jne 0x2ca41ad"}
controls(ops, pins, [(a, -1) for a in pins])
rows = run("readelf", "-rW", node).splitlines()
for slot, symbol in [(0x64dfdc8, "5ce8da0"), (0x64dfdb8, "5ce86d0"),
                     (0x64df4c0, "1680cab"), (0x64ee178, "_Unwind_Resume@GCC_3.0")]:
    row, = [r for r in rows if r.startswith(f"{slot:016x} ")]
    assert symbol in row.split()
    print(row)
plt = run("objdump","-d","-j",".plt","--start-address=0x63f0a50",
          "--stop-address=0x63f0a56",node)
assert "64ee178" in plt and "_Unwind_Resume@plt" in plt
print(plt.strip())

def build(tmp, path):
    obj = tmp / "outer.o"
    run("rustc","--crate-type","lib","--edition=2021","-O","--emit=obj",path,"-o",obj)
    reloc = run("objdump","-r",obj)
    sections = {}
    for name in bodies:
        block, = [b.strip() for b in reloc.split("\n\n") if "RELOCATION RECORDS FOR [.text._ZN4core3ptr" in b
                  and sections_by_stage[name] in b.strip().splitlines()[0]]
        section = block.split("[")[1].split("]")[0]
        binary = tmp / "section"
        run("objcopy","--dump-section",f"{section}={binary}",obj)
        sections[name] = (binary.read_bytes(), block)
    return sections

def compare(name, raw, block):
    start, end = bodies[name]
    assert len(raw) == end-start
    actual = span(start,end)
    placed = bytearray(raw)
    records = []
    print(block)
    for line in block.splitlines()[2:]:
        offset, kind, expr = line.split()
        pos = int(offset,16)
        symbol, addend = expr.split("-")
        key, = [k for k in targets if k in symbol]
        expected, dest = targets[key]
        assert kind == "R_X86_64_"+expected and int(addend,16)==4
        assert placed[pos:pos+4] == bytes(4)
        struct.pack_into("<i",placed,pos,dest-4-(start+pos))
        records.append(dict(offset=pos, kind=kind, label=key, destination=hex(dest), addend=-4))
    assert len(records) == 6
    equal = sum(a==b for a,b in zip(raw,actual))
    print(name,"unplaced",equal,len(raw),raw.hex())
    print(name,"placed",sum(a==b for a,b in zip(placed,actual)),len(raw),placed.hex())
    assert placed == actual
    for rec in records:
        bad = placed.copy()
        pos = rec["offset"]
        struct.pack_into("<i", bad, pos, int(rec["destination"],16)-3-(start+pos))
        assert bad != actual
    print("rejected wrong addends",len(records))
    for i in range(len(placed)):
        bad = placed.copy()
        bad[i] ^= 1
        assert bad != actual
    print("rejected one bit change at each byte",len(placed))
    return dict(label=name+" drop glue",component="node-runtime",dependency="rust-core",
                start=hex(start),end=hex(end),
                size=len(raw),offset=0,source_sha256=hash_of(program),
                object_section_sha256=hash_of(raw),raw_equal=equal,relocations=records,
                placed_equal=len(placed),placed_sha256=hash_of(placed),
                target_body_sha256=hash_of(actual),masks=[],file=name+".hex"),placed

out = Path(sys.argv[1])
with tempfile.TemporaryDirectory() as folder:
    tmp = Path(folder)
    source = tmp/"read.rs"
    source.write_bytes(program)
    alternate = tmp/"negative.rs"
    alternate.write_text(source.read_text(encoding="utf-8").replace("#[inline(never)]","#[inline(always)]"), encoding="utf-8")
    for name,(raw,block) in build(tmp,alternate).items():
        print("external helper negative",name,len(raw),raw.hex())
        assert len(raw)!=bodies[name][1]-bodies[name][0]
    first = build(tmp,source)
    assert first == build(tmp,source)
    results = []
    for name,(raw,block) in first.items():
        record,placed = compare(name,raw,block)
        results.append(record)
        (out/record["file"]).write_text(placed.hex()+"\n", encoding="utf-8")
    (out/"results.json").write_text(json.dumps(dict(target_sha256=digest,bodies=results),indent=2)+"\n", encoding="utf-8")
    for flags in [[],["-O"]]:
        test = tmp/"test"
        run("rustc","--edition=2021","--test",source,*flags,"-o",test)
        result = subprocess.run([test,"--nocapture","--test-threads=1"],text=True,
                                capture_output=True,check=True)
        print(flags,re.sub(r"finished in .*","",result.stdout).strip())
        assert result.stderr.count("panicked at")==22
        print("expected caught panics",22)
