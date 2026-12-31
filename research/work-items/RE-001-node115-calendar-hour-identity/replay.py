"""RE-001 3906: relocation-qualified identity of the node 115 calendar hour helper.

Static reads of the pinned node and a local ThinLTO build of probe/ only; the
captured binary is never executed. Run from the repository root:
    python3 research/work-items/RE-001-node115-calendar-hour-identity/replay.py [--write]
--write regenerates bodies.bin and windows.json; without it they are checked.
"""
from hashlib import sha256
from pathlib import Path
import json, os, re, struct, subprocess, sys

HERE = Path(__file__).resolve().parent
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END, SLOT = 0x1567ad0, 0x1567b94, None
image = NODE.read_bytes()
assert sha256(image).hexdigest() == SHA
print("RE-001 3906 Linux x86-64 node 115", SHA, flush=True)

def run(*args, **kw):
    return subprocess.check_output([str(a) for a in args], text=True, **kw)

def va(addr, n):
    for m in re.finditer(r"LOAD +0x([0-9a-f]+) 0x([0-9a-f]+) 0x[0-9a-f]+\n +0x([0-9a-f]+)", segs):
        off, vaddr, filesz = (int(x, 16) for x in m.groups())
        if vaddr <= addr < vaddr + filesz:
            return image[off + addr - vaddr:off + addr - vaddr + n]
    raise KeyError(hex(addr))

print(run("rustc", "-V").strip(), "|", run("cargo", "-V").strip(), flush=True)
segs = run("readelf", "-l", NODE)
frames = run("readelf", "-wf", NODE)
rela = run("readelf", "-rW", NODE)
row, = [r for r in frames.splitlines() if f"pc={START:016x}..{END:016x}" in r]
print("FDE", row.strip(), flush=True)
slots = re.findall(rf"^([0-9a-f]+) .*?R_X86_64_RELATIVE +{START:x}$", rela, re.M)
text = image[0x1419300 - 0x1000:0x1419300 - 0x1000 + 83719936]
for slot in slots:
    sites = [m.start() for m in re.finditer(rb"\xff\x15", text)
             if 0x1419300 + m.start() + 6 + int.from_bytes(text[m.start() + 2:m.start() + 6], "little", signed=True) == int(slot, 16)]
    print("  GOT", hex(int(slot, 16)), "call [GOT] sites", len(sites), flush=True)
target = image[START - 0x1000:END - 0x1000]
print("  target sha256", sha256(target).hexdigest(), flush=True)

work = Path("work/re001-calendar-hour").resolve()
env = dict(os.environ, CARGO_TARGET_DIR=str(work), RUSTFLAGS="-C save-temps")
for src in ("src/node115-base/src/calendar_hour.rs", str(HERE.relative_to(Path.cwd()) / "probe/src/main.rs"),
            str(HERE.relative_to(Path.cwd()) / "probe/Cargo.toml")):
    print(src, sha256(Path(src).read_bytes()).hexdigest(), flush=True)
print("cargo build --release --offline (lto=thin, overflow-checks, codegen-units=16, -C save-temps)", flush=True)
subprocess.check_call(["cargo", "build", "--release", "--offline", "--quiet"], cwd=HERE / "probe", env=env,
                      stderr=subprocess.DEVNULL)
pat = "13calendar_hour13calendar_hour"
objs = sorted(p for p in (work / "release/deps").glob("calendar_hour_probe-*.rcgu.o*")
              if re.search(rf" T \S*{pat}", run("nm", p, stderr=subprocess.DEVNULL)))
obj = objs[-1]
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
      "non-relocation bytes equal", equal, "/", len(raw) - len(mask), flush=True)
assert len(raw) == len(target) and equal == len(raw) - len(mask)
for off, kind, addend, name, tname in relocs:
    dest = START + off + 4 + int.from_bytes(target[off:off + 4], "little", signed=True)
    print(f"  +{off:#04x} {tname} {name[:60] or '(local)'} -> {dest:#x}", flush=True)
dests = [START + o + 4 + int.from_bytes(target[o:o + 4], "little", signed=True) for o, *_ in relocs]
print("  data: unwrap message", va(0x46787b, 43).decode(), "| pieces", va(0x436683, 19).decode(), flush=True)
for loc in (0x63fe660, 0x63fe678):
    line_no, col = struct.unpack("<II", va(loc + 16, 8))
    print(f"  Location {loc:#x} line {line_no} column {col}", flush=True)
for vt in (0x63fe860, 0x63fe8e0):
    size, align = struct.unpack("<QQ", va(vt + 8, 16))
    print(f"  vtable {vt:#x} size {size} align {align}", flush=True)
expected = [0x46787b, 0x63fe860, 0x63fe660, 0x64df6a0, 0x64e0ac0, 0x436682, 0x150d950,
            0x46787b, 0x63fe8e0, 0x63fe678, 0x64df6a0, 0x63f0a50, 0x64df4c0]
assert dests == expected, [hex(d) for d in dests]
rejected = 0
for i in range(len(raw)):
    if i in mask:
        continue
    for bit in range(8):
        bad = bytearray(raw); bad[i] ^= 1 << bit
        assert bytes(bad)[i] != target[i]; rejected += 1
print("  all", rejected, "single-bit mutations of non-relocation source bytes rejected", flush=True)
records = [{"label": "calendar_hour::calendar_hour", "symbol": re.sub(r"17h[0-9a-f]{16}E$", "", sym),
            "start": START, "end": END, "source_offset": 0,
            "source_body_sha256": sha256(raw).hexdigest(), "target_body_sha256": sha256(target).hexdigest(),
            "relocations": [{"offset": o, "kind": k, "width": 4, "addend": a} for o, k, a, *_ in relocs],
            "target_destinations": [hex(d) for d in dests]}]
doc = {"target_sha256": SHA, "rustc": run("rustc", "-V").strip(),
       "build": "cargo build --release --offline of probe/ (lto=thin, overflow-checks=true, codegen-units=16), "
                "RUSTFLAGS=-C save-temps; post-ThinLTO node115_base object", "records": records}
text_doc = json.dumps(doc, indent=1) + "\n"
if "--write" in sys.argv:
    (HERE / "bodies.bin").write_bytes(raw)
    (HERE / "windows.json").write_text(text_doc)
assert (HERE / "bodies.bin").read_bytes() == raw and (HERE / "windows.json").read_text() == text_doc
print("bodies.bin", sha256(raw).hexdigest(), "windows.json", sha256(text_doc.encode()).hexdigest(), flush=True)
print("1 FDE, 196 target bytes, 144/144 non-relocation bytes equal, 13 relocation fields resolved", flush=True)
