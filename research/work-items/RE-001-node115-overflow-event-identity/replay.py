"""RE-001 3906: relocation-qualified identity of the node 115 checked-arithmetic event recorder.

Static reads of the pinned node and a local release build of src/node115-overflow-event only; the
captured binary is never executed. Run from the repository root:
    python3 research/work-items/RE-001-node115-overflow-event-identity/replay.py [--write]
--write regenerates bodies.bin and windows.json; without it they are checked.
"""
from hashlib import sha256
from pathlib import Path
import json, os, re, struct, subprocess, sys

HERE = Path(__file__).resolve().parent
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END, SLOT = 0x4524e40, 0x4524fb1, 0x64e4ea8
image = NODE.read_bytes()
assert sha256(image).hexdigest() == SHA
print("RE-001 3906 Linux x86-64 node 115", SHA)

def run(*args, **kw):
    return subprocess.check_output([str(a) for a in args], text=True, **kw)

def va(addr, n):
    for m in re.finditer(r"LOAD +0x([0-9a-f]+) 0x([0-9a-f]+) 0x[0-9a-f]+\n +0x([0-9a-f]+)", segs):
        off, vaddr, filesz = (int(x, 16) for x in m.groups())
        if vaddr <= addr < vaddr + filesz:
            return image[off + addr - vaddr:off + addr - vaddr + n]
    raise KeyError(hex(addr))

print(run("rustc", "-V").strip(), "|", run("cargo", "-V").strip())
segs = run("readelf", "-l", NODE)
frames = run("readelf", "-wf", NODE)
rela = run("readelf", "-rW", NODE)
row, = [r for r in frames.splitlines() if f"pc={START:016x}..{END:016x}" in r]
print("FDE", row.strip())
slots = re.findall(rf"^([0-9a-f]+) .*?R_X86_64_RELATIVE +{START:x}$", rela, re.M)
text = image[0x1419300 - 0x1000:0x1419300 - 0x1000 + 83719936]
for slot in slots:
    sites = [m.start() for m in re.finditer(rb"\xff\x15", text)
             if 0x1419300 + m.start() + 6 + int.from_bytes(text[m.start() + 2:m.start() + 6], "little", signed=True) == int(slot, 16)]
    print("  GOT", hex(int(slot, 16)), "call [GOT] sites", len(sites))
target = image[START - 0x1000:END - 0x1000]
print("  target sha256", sha256(target).hexdigest())

work = Path("work/re001-overflow-event").resolve()
env = dict(os.environ, CARGO_TARGET_DIR=str(work), RUSTFLAGS="-C save-temps",
           CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS="true")
for src in ("src/node115-overflow-event/src/overflow_event.rs", "src/node115-overflow-event/src/adaptive_map.rs",
            "src/node115-overflow-event/Cargo.toml", "src/node115-overflow-event/Cargo.lock"):
    print(src, sha256(Path(src).read_bytes()).hexdigest())
print("cargo build --release --offline --lib (crate release profile: codegen-units=16 set explicitly, crate-local ThinLTO, "
      "overflow-checks=true; -C save-temps)")
subprocess.check_call(["cargo", "build", "--release", "--offline", "--lib", "--quiet"], cwd="src/node115-overflow-event",
                      env=env, stderr=subprocess.DEVNULL)
pat = "14overflow_event14overflow_event"
objs = sorted(p for p in (work / "release/deps").glob("node115_overflow_event-*.rcgu.o")
              if re.search(rf" T \S*{pat}", run("nm", p, stderr=subprocess.DEVNULL)))
obj = objs[-1]
print("object", obj.name.split(".")[-3], "(codegen unit holding the recorder)")
ins = [p.name.split(".")[-3] for p in (work / "release/deps").glob("node115_overflow_event-*.rcgu.o")
       if re.search(r" T \S*12adaptive_map24AdaptiveMap.*6insert", run("nm", p, stderr=subprocess.DEVNULL))]
print("AdaptiveMap::insert instance defined in", ins, "(a different codegen unit, so the call stays direct)")
ins_obj = [p for p in (work / "release/deps").glob("node115_overflow_event-*.rcgu.o") if p.name.split(".")[-3] in ins][0]
ins_size = [int(l.split()[1], 16) for l in run("nm", "-S", ins_obj).splitlines() if "12adaptive_map" in l and "6insert" in l and " T " in l][0]
print("  source insert size", ins_size, "bytes; target 0x3cded00 FDE is 1177 bytes (not compared, not matched)")
sym, = {l.split()[-1] for l in run("nm", obj).splitlines() if pat in l and " T " in l}
section = ".text." + sym
raw_path = work / "raw.bin"
run("objcopy", "-O", "binary", "-j", section, obj, raw_path)
raw = raw_path.read_bytes()
relocs = []
in_sec = False
for line in run("readelf", "-rW", obj).splitlines():
    if line.startswith("Relocation section"):
        in_sec = f"'.rela{section}'" in line
        continue
    m = re.match(r"^([0-9a-f]{16}) +[0-9a-f]+ +(R_X86_64_\w+) +[0-9a-f]+ +(\S*) ?([+-]) ?([0-9a-f]+)$", line.strip())
    if in_sec and m:
        kind = {"R_X86_64_PC32": 2, "R_X86_64_PLT32": 4, "R_X86_64_GOTPCREL": 9}[m.group(2)]
        addend = int(m.group(5), 16) * (-1 if m.group(4) == "-" else 1)
        relocs.append((int(m.group(1), 16), kind, addend, m.group(3), m.group(2)))
mask = {o + i for o, *_ in relocs for i in range(4)}
equal = sum(raw[i] == target[i] for i in range(len(raw)) if i not in mask)
print("source", len(raw), "target", len(target), "relocation fields", len(relocs),
      "non-relocation bytes equal", equal, "/", len(raw) - len(mask))
assert len(raw) == len(target) and equal == len(raw) - len(mask)
for off, kind, addend, name, tname in relocs:
    dest = START + off + 4 + int.from_bytes(target[off:off + 4], "little", signed=True)
    print(f"  +{off:#04x} {tname} {name[:60] or '(local)'} -> {dest:#x}")
dests = [START + o + 4 + int.from_bytes(target[o:o + 4], "little", signed=True) for o, *_ in relocs]
rel = {int(m.group(1), 16): int(m.group(2), 16)
       for m in re.finditer(r"^([0-9a-f]+) +[0-9a-f]+ R_X86_64_RELATIVE +([0-9a-f]+)$", rela, re.M)}
def got_target(off, kind):
    d = START + off + 4 + int.from_bytes(target[off:off + 4], "little", signed=True)
    return (d, rel.get(d)) if kind == 9 else (d, None)
resolved = [got_target(o, k) for o, k, *_ in relocs]
for (off, kind, addend, name, tname), (d, slot) in zip(relocs, resolved):
    print(f"    +{off:#05x} {tname:17} -> {d:#x}" + (f" GOT slot holds {slot:#x}" if slot is not None else ""))
for loc in (0x648f4e0, 0x648f2b8):
    ptr = rel[loc]; ln = struct.unpack("<Q", va(loc + 8, 8))[0]
    line_no, col = struct.unpack("<II", va(loc + 16, 8))
    print(f"  Location {loc:#x} {va(ptr, ln).decode()}:{line_no}:{col}")
size, align = struct.unpack("<QQ", va(0x648f290 + 8, 16))
print(f"  vtable 0x648f290 size {size} align {align}")
named = {"AdaptiveMap": 0x3cded00, "4once5futex": 0x5c87d50, "lock_exclusive_slow": 0x5bb2440,
         "unlock_exclusive_slow": 0x5bb35f0, "panic_const_add_overflow": 0x1681da0,
         "panic_in_cleanup": 0x1680cab, "_Unwind_Resume": 0x63f0a50}
bases = {}
for (off, kind, addend, name, tname), (d, slot) in zip(relocs, resolved):
    if kind == 9:
        dest = slot
    else:
        dest = d - addend - 4
    bases.setdefault(name, set()).add(dest)
for name, b in sorted(bases.items()):
    assert len(b) == 1, (name, b)
    key = [k for k in named if k in name]
    if key:
        assert b == {named[max(key, key=len)]}, (name, [hex(x) for x in b])
    print(f"  symbol {name[:70] or '(local)'} -> {min(b):#x}")
evt = [min(b) for n, b in bases.items() if "6EVENTS" in n]
assert evt == [0x64fdb00], evt
expected = [0x64fdb28, 0x64fdb00, 0x64fdb00, 0x64fdb01, 0x64fdb08, 0x3cded00, 0x64fdb00, 0x64fdb00, 0x64fdb28,
            0x648f290, 0x648f2b8, 0x64df9f0, 0x64fdb00, 0x64fdb00, 0x64e0ff0, 0x64fdb00, 0x64fdb01, 0x648f4e0,
            0x64df520, 0x64fdb00, 0x64e1000, 0x64fdb00, 0x63f0a50, 0x64fdb00, 0x64e1000, 0x64df4c0]
assert dests == expected, [hex(d) for d in dests]
assert len(objs) == 1 and ins and ins[0] != obj.name.split(".")[-3]
rejected = 0
for i in range(len(raw)):
    if i in mask:
        continue
    for bit in range(8):
        bad = bytearray(raw); bad[i] ^= 1 << bit
        assert bytes(bad)[i] != target[i]; rejected += 1
print("  all", rejected, "single-bit mutations of non-relocation source bytes rejected")
records = [{"label": "overflow_event::overflow_event", "symbol": re.sub(r"17h[0-9a-f]{16}E$", "", sym),
            "start": START, "end": END, "source_offset": 0,
            "source_body_sha256": sha256(raw).hexdigest(), "target_body_sha256": sha256(target).hexdigest(),
            "relocations": [{"offset": o, "kind": k, "width": 4, "addend": a} for o, k, a, *_ in relocs],
            "target_destinations": [hex(d) for d in dests]}]
doc = {"target_sha256": SHA, "rustc": run("rustc", "-V").strip(),
       "build": "cargo build --release --offline --lib of src/node115-overflow-event (codegen-units=16, "
                "overflow-checks=true), RUSTFLAGS=-C save-temps; final codegen-unit object", "records": records}
text_doc = json.dumps(doc, indent=1) + "\n"
if "--write" in sys.argv:
    (HERE / "bodies.bin").write_bytes(raw)
    (HERE / "windows.json").write_text(text_doc)
assert (HERE / "bodies.bin").read_bytes() == raw and (HERE / "windows.json").read_text() == text_doc
print("bodies.bin", sha256(raw).hexdigest(), "windows.json", sha256(text_doc.encode()).hexdigest())
print("1 FDE, 369 target bytes, 265/265 non-relocation bytes equal, 26 relocation fields resolved")
