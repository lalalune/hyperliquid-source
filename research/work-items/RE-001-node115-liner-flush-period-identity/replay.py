"""RE-001 3906: relocation-qualified identity of the node 115 LINER_FLUSH_PERIOD
initializer (0x14c4770), the fn() -> f64 stored in the base cadence LazyLock.

Static reads of the pinned node and a local ThinLTO build of probe/ only; the captured
binary is never executed. Run from the repository root:
    python3 research/work-items/RE-001-node115-liner-flush-period-identity/replay.py [--write]
--write regenerates bodies.bin and windows.json; without it they are checked.
"""
from hashlib import sha256
from pathlib import Path
import json, os, re, struct, subprocess, sys

HERE = Path(__file__).resolve().parent
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
image = NODE.read_bytes()
assert sha256(image).hexdigest() == SHA
print("RE-001 3906 Linux x86-64 node 115", SHA, flush=True)


def run(*args, **kw):
    return subprocess.check_output([str(a) for a in args], text=True, **kw)


segs = run("readelf", "-l", NODE)


def va(addr, n):
    for m in re.finditer(r"LOAD +0x([0-9a-f]+) 0x([0-9a-f]+) 0x[0-9a-f]+\n +0x([0-9a-f]+)", segs):
        off, vaddr, filesz = (int(x, 16) for x in m.groups())
        if vaddr <= addr < vaddr + filesz:
            return image[off + addr - vaddr:off + addr - vaddr + n]
    raise KeyError(hex(addr))


print(run("rustc", "-V").strip(), "|", run("cargo", "-V").strip(), flush=True)
frames = run("readelf", "-wf", NODE)
rela = run("readelf", "-rW", NODE)
rel = {int(m.group(1), 16): int(m.group(2), 16)
       for m in re.finditer(r"^([0-9a-f]+) +[0-9a-f]+ R_X86_64_RELATIVE +([0-9a-f]+)$", rela, re.M)}

START, END = 0x14c4770, 0x14c48cd
GOT = {"3env4__var": (0x64e0040, 0x5c9a340), "7FromStr8from_str": (0x64e0048, 0x16876b0),
       "_rjem_sdallocx": (0x64df4a0, 0x635de30), "6option13unwrap_failed": (0x64df830, None),
       "6result13unwrap_failed": (0x64df6a0, None)}
EXPECTED = [0x464990, 0x64e0040, 0x459718, 0x64df4a0, 0x459718, 0x64e0048, 0x64df4a0, 0x63f8df8, 0x64df830,
            0x4649ca, 0x63f8e60, 0x63f8de0, 0x64df6a0, 0x64df4a0, 0x63f0a50]

work = Path("work/re001-liner-flush-probe").resolve()
env = dict(os.environ, CARGO_TARGET_DIR=str(work), RUSTFLAGS="-C save-temps")
rel_here = HERE.relative_to(Path.cwd())
for src in ("src/node115-base/src/cadence.rs", "src/node115-base/Cargo.toml",
            rel_here / "probe/Cargo.toml", rel_here / "probe/Cargo.lock", rel_here / "probe/src/main.rs"):
    print(src, sha256(Path(src).read_bytes()).hexdigest(), flush=True)
print("cargo build --release --offline of probe/ (lto=thin, overflow-checks=true, codegen-units=16, "
      "node115-base codegen-units=1, tikv-jemallocator global allocator, -C save-temps)", flush=True)
CGU16 = "--cgu16" in sys.argv
if CGU16:
    work = work.with_name(work.name + "-cgu16")
    env["CARGO_TARGET_DIR"] = str(work)
    print("NEGATIVE CONTROL: same build with --config profile.release.package.node115-base.codegen-units=16", flush=True)
extra = ["--config", "profile.release.package.node115-base.codegen-units=16"] if CGU16 else []
subprocess.check_call(["cargo", "build", "--release", "--offline", "--quiet", *extra], cwd=HERE / "probe", env=env,
                      stderr=subprocess.DEVNULL)
objs = sorted((work / "release/deps").glob("liner_flush_period_probe-*.node115_base-*.rcgu.o.rcgu.o"))
hits = []
for p in objs:
    for line in run("nm", "-S", p, stderr=subprocess.DEVNULL).splitlines():
        f = line.split()
        if len(f) == 4 and f[2] in "tT" and "8function6FnOnce9call_once17h" in f[3]:
            hits.append((p, f[3]))
found = []
for obj, sym in hits:
    section = ".text." + sym
    raw_path = work / "raw.bin"
    run("objcopy", "-O", "binary", "-j", section, obj, raw_path)
    raw = raw_path.read_bytes()
    if b"\xba\x12\x00\x00\x00" in raw and b"\x48\x83\xc4" in raw:
        found.append((obj, sym, raw))
(obj, sym, raw), = found
print("== LINER_FLUSH_PERIOD initializer", hex(START), "<-", sym, "in", obj.name.split(".")[-4], flush=True)
row, = [r for r in frames.splitlines() if "pc=%016x..%016x" % (START, END) in r]
print("FDE", row.strip(), flush=True)
slots = [a for a, v in rel.items() if v == START]
print("  referenced only as data from", [hex(s) for s in slots], "(LazyLock<f64> init fn pointer)", flush=True)
assert slots == [0x64efce0]
target = image[START - 0x1000:END - 0x1000]
print("  target sha256", sha256(target).hexdigest(), flush=True)
relocs, in_sec = [], False
for line in run("readelf", "-rW", obj).splitlines():
    if line.startswith("Relocation section"):
        in_sec = (".rela.text." + sym + chr(39)) in line
        continue
    m = re.match(r"^([0-9a-f]{16}) +[0-9a-f]+ +(R_X86_64_\w+) +[0-9a-f]+ +(\S*) ?([+-]) ?([0-9a-f]+)$", line.strip())
    if in_sec and m:
        kind = dict(R_X86_64_PC32=2, R_X86_64_PLT32=4, R_X86_64_GOTPCREL=9)[m.group(2)]
        addend = int(m.group(5), 16) * (-1 if m.group(4) == "-" else 1)
        relocs.append((int(m.group(1), 16), kind, addend, m.group(3), m.group(2)))
mask = set(o + i for o, *_ in relocs for i in range(4))
equal = sum(raw[i] == target[i] for i in range(min(len(raw), len(target))) if i not in mask)
print("  source", len(raw), "target", len(target), "relocation fields", len(relocs),
      "non-relocation bytes equal", equal, "/", len(raw) - len(mask), flush=True)
if CGU16:
    print("  NOT MATCHED at node115-base codegen-units=16 (size or bytes differ)", flush=True)
    assert not (len(raw) == len(target) and equal == len(raw) - len(mask))
    sys.exit(0)
assert len(raw) == len(target) and equal == len(raw) - len(mask)
dests = []
for off, kind, addend, name, tname in relocs:
    d = START + off + 4 + int.from_bytes(target[off:off + 4], "little", signed=True)
    dests.append(d)
    slot = rel.get(d) if kind == 9 else None
    print("    +%#05x %-17s %-60s -> %#x" % (off, tname, name[:60] or "(local)", d)
          + (" GOT slot holds %#x" % slot if slot is not None else ""), flush=True)
    key = [k for k in GOT if k in name]
    if key:
        gslot, holds = GOT[key[0]]
        assert kind == 9 and d == gslot, (name, hex(d))
        if holds:
            assert slot == holds, (name, hex(slot))
    if name == "_Unwind_Resume":
        assert d == 0x63f0a50
assert dests == EXPECTED, [hex(d) for d in dests]
assert va(0x464990, 18) == b"LINER_FLUSH_PERIOD"
assert va(0x4649ca, 43) == b"called `Result::unwrap()` on an `Err` value"
assert struct.unpack("<d", va(0x459718, 8))[0] == 60.0
print("  0x464990", va(0x464990, 18), "| 0x459718 f64", struct.unpack("<d", va(0x459718, 8))[0],
      "| 0x4649ca", va(0x4649ca, 43), flush=True)
for loc in (0x63f8df8, 0x63f8de0):
    ptr = rel[loc]; ln = struct.unpack("<Q", va(loc + 8, 8))[0]
    line_no, col = struct.unpack("<II", va(loc + 16, 8))
    print("  Location %#x %s:%d:%d" % (loc, va(ptr, ln).decode(), line_no, col), flush=True)
print("  ParseFloatError Debug vtable 0x63f8e60 size/align", struct.unpack("<QQ", va(0x63f8e68, 16)), flush=True)
rejected = 0
for i in range(len(raw)):
    if i in mask:
        continue
    for bit in range(8):
        bad = bytearray(raw); bad[i] ^= 1 << bit
        assert bytes(bad)[i] != target[i]; rejected += 1
print("  all", rejected, "single-bit mutations of non-relocation source bytes rejected", flush=True)
records = [dict(label="cadence LINER_FLUSH_PERIOD LazyLock initializer (FnOnce::call_once of the closure)",
                symbol=re.sub(r"17h[0-9a-f]{16}E$", "", sym), start=START, end=END, source_offset=0,
                source_body_sha256=sha256(raw).hexdigest(), target_body_sha256=sha256(target).hexdigest(),
                relocations=[dict(offset=o, kind=k, width=4, addend=a) for o, k, a, *_ in relocs],
                target_destinations=[hex(d) for d in dests])]
doc = dict(target_sha256=SHA, rustc=run("rustc", "-V").strip(),
           build="cargo build --release --offline of probe/ (lto=thin, overflow-checks=true, codegen-units=16, "
                 "node115-base codegen-units=1, tikv-jemallocator), RUSTFLAGS=-C save-temps; post-ThinLTO node115_base object",
           records=records)
text_doc = json.dumps(doc, indent=1) + "\n"
if "--write" in sys.argv:
    (HERE / "bodies.bin").write_bytes(raw)
    (HERE / "windows.json").write_text(text_doc)
assert (HERE / "bodies.bin").read_bytes() == raw and (HERE / "windows.json").read_text() == text_doc
print("bodies.bin", sha256(raw).hexdigest(), "windows.json", sha256(text_doc.encode()).hexdigest(), flush=True)
print("1 FDE, 349 target bytes; 0x14c4770", equal, "/", len(raw) - len(mask), "non-relocation bytes equal;",
      len(relocs), "relocation fields resolved", flush=True)
