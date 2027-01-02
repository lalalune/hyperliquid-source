"""RE-001 3906 wave 2: relocation-qualified identity of two node 115 base/src/l1_map/entry.rs FDEs,
Entry::or_default (0x2423f70) and Entry::or_insert_with (0x3f189f0).

Static reads of the pinned node and one local rustc 1.95.0 object build of crate/src/lib.rs only; the
captured binary is never executed. Run from the repository root:
    python3 research/work-items/RE-001-node115-foundation-l1map-entry-wave2/replay.py [--write]
--write regenerates bodies.bin and windows.json; without it they are checked.
"""
from hashlib import sha256
from pathlib import Path
import json, re, struct, subprocess, sys

HERE = Path(__file__).resolve().parent
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
image = NODE.read_bytes()
if not (sha256(image).hexdigest() == SHA):
    raise AssertionError()
print("RE-001 3906 Linux x86-64 node 115", SHA)


def run(*args, **kw):
    return subprocess.check_output([str(a) for a in args], text=True, **kw)


segs = run("readelf", "-l", NODE)


def va(addr, n):
    for m in re.finditer(r"LOAD +0x([0-9a-f]+) 0x([0-9a-f]+) 0x[0-9a-f]+\n +0x([0-9a-f]+)", segs):
        off, vaddr, filesz = (int(x, 16) for x in m.groups())
        if vaddr <= addr < vaddr + filesz:
            return image[off + addr - vaddr:off + addr - vaddr + n]
    raise KeyError(hex(addr))


frames = run("readelf", "-wf", NODE)
fde_starts = set(int(m.group(1), 16) for m in re.finditer(r"pc=([0-9a-f]{16})\.\.", frames))
rela = run("readelf", "-rW", NODE)
rel = dict((int(m.group(1), 16), int(m.group(2), 16))
           for m in re.finditer(r"^([0-9a-f]+) +[0-9a-f]+ R_X86_64_RELATIVE +([0-9a-f]+)$", rela, re.M))

TARGETS = [
    dict(label="base/src/l1_map/entry.rs Entry::or_default<K20 (repr(u16) enum + [u16; 9]), u64>",
         pat="10or_default", start=0x2423f70, end=0x24240af,
         expected=[0x26d7bc0, 0x24be490, 0x5ee15f, 0x642faf0, 0x64df770]),
    dict(label="base/src/l1_map/entry.rs Entry::or_insert_with<K16E2, V56, closure calling 0x36738e0(3, &_)>",
         pat="14or_insert_with", start=0x3f189f0, end=0x3f18b93,
         expected=[0x36738e0, 0x454bf20, 0x3709690, 0x7c624d, 0x647dc88, 0x64df770]),
]

crate = HERE.relative_to(Path.cwd()) / "crate"
for src in ("src/lib.rs", "Cargo.toml", "Cargo.lock"):
    print(crate / src, sha256((crate / src).read_bytes()).hexdigest())
print(run("rustc", "+1.95.0", "-V").strip())
work = Path("work/re001-l1map-entry-wave2")
work.mkdir(parents=True, exist_ok=True)
obj = work / "w2.o"
cmd = ["rustc", "+1.95.0", "--edition=2021", "--crate-type=lib", "--crate-name=foundation_l1map_entry_w2",
       "-C", "opt-level=3", "-C", "overflow-checks=on", "-C", "relocation-model=pie", "-C", "lto=off",
       "-C", "codegen-units=1", "--emit=obj", str(crate / "src/lib.rs"), "-o", str(obj)]
print(" ".join(cmd))
subprocess.check_call(cmd)
syms = run("nm", "-S", obj)

bodies = b""
records = []
for t in TARGETS:
    start, end = t["start"], t["end"]
    print("==", t["label"], hex(start))
    row, = [r for r in frames.splitlines() if "pc=%016x..%016x" % (start, end) in r]
    print("FDE", row.strip())
    target = image[start - 0x1000:end - 0x1000]
    if not (target == va(start, end - start)):
        raise AssertionError()
    print("  target sha256", sha256(target).hexdigest())
    cands = [l.split() for l in syms.splitlines() if t["pat"] in l and re.search(r" [Tt] ", l)]
    for c in cands:
        print("  candidate", c[-1], "size", int(c[1], 16))
    sym, = [c[-1] for c in cands if int(c[1], 16) == end - start]
    section = ".text." + sym
    raw_path = work / "raw.bin"
    run("objcopy", "-O", "binary", "-j", section, obj, raw_path)
    raw = raw_path.read_bytes()
    relocs = []
    in_sec = False
    for line in run("readelf", "-rW", obj).splitlines():
        if line.startswith("Relocation section"):
            in_sec = (".rela" + section + chr(39)) in line
            continue
        m = re.match(r"^([0-9a-f]{16}) +[0-9a-f]+ +(R_X86_64_\w+) +[0-9a-f]+ +(\S*) ?([+-]) ?([0-9a-f]+)$", line.strip())
        if in_sec and m:
            kind = dict(R_X86_64_PC32=2, R_X86_64_PLT32=4, R_X86_64_GOTPCREL=9)[m.group(2)]
            addend = int(m.group(5), 16) * (-1 if m.group(4) == "-" else 1)
            relocs.append((int(m.group(1), 16), kind, addend, m.group(3), m.group(2)))
    mask = set(o + i for o, *_ in relocs for i in range(4))
    equal = sum(raw[i] == target[i] for i in range(len(raw)) if i not in mask)
    print("  source", len(raw), "target", len(target), "relocation fields", len(relocs),
          "non-relocation bytes equal", equal, "/", len(raw) - len(mask))
    if not (len(raw) == len(target) and equal == len(raw) - len(mask)):
        raise AssertionError()
    dests = []
    for off, kind, addend, name, tname in relocs:
        d = start + off + 4 + int.from_bytes(target[off:off + 4], "little", signed=True)
        dests.append(d)
        note = ""
        if kind == 9:
            note = " GOT slot holds %#x" % rel[d] if d in rel else " GOT slot (no RELATIVE entry)"
        elif kind == 4:
            if not (d in fde_starts):
                raise AssertionError(hex(d))
            note = " FDE start"
        elif ".Lanon." in name:
            if d in rel:
                ptr = rel[d]
                ln = struct.unpack("<Q", va(d + 8, 8))[0]
                line_no, col = struct.unpack("<II", va(d + 16, 8))
                note = " Location %s:%d:%d" % (va(ptr, ln).decode(), line_no, col)
                if not (va(ptr, ln) == b"base/src/l1_map/entry.rs"):
                    raise AssertionError()
            else:
                note = " bytes %r" % va(d, 20)
                if not (va(d, 20) == b"Out of bounds access"):
                    raise AssertionError()
        print("    +%#05x %-17s %-60s -> %#x%s" % (off, tname, name[:60] or "(local)", d, note))
    if t["expected"] is None:
        print("  UNPINNED", [hex(d) for d in dests])
    else:
        if not (dests == t["expected"]):
            raise AssertionError([hex(d) for d in dests])
    rejected = 0
    for i in range(len(raw)):
        if i in mask:
            continue
        for bit in range(8):
            bad = bytearray(raw)
            bad[i] ^= 1 << bit
            if not (bytes(bad)[i] != target[i]):
                raise AssertionError()
            rejected += 1
    print("  all", rejected, "single-bit mutations of non-relocation source bytes rejected")
    records.append(dict(label=t["label"], symbol=re.sub(r"17h[0-9a-f]{16}E$", "", sym),
                        start=start, end=end, source_offset=len(bodies),
                        source_body_sha256=sha256(raw).hexdigest(), target_body_sha256=sha256(target).hexdigest(),
                        relocations=[dict(offset=o, kind=k, width=4, addend=a) for o, k, a, *_ in relocs],
                        target_destinations=[hex(d) for d in dests]))
    bodies += raw

doc = dict(target_sha256=SHA, rustc=run("rustc", "+1.95.0", "-V").strip(), build=" ".join(cmd[2:]), records=records)
text_doc = json.dumps(doc, indent=1) + "\n"
if "--write" in sys.argv:
    (HERE / "bodies.bin").write_bytes(bodies)
    (HERE / "windows.json").write_text(text_doc)
if not ((HERE / "bodies.bin").read_bytes() == bodies and (HERE / "windows.json").read_text() == text_doc):
    raise AssertionError()
print("bodies.bin", sha256(bodies).hexdigest(), "windows.json", sha256(text_doc.encode()).hexdigest())
print("2 FDEs, %d target bytes; all non-relocation bytes equal; %d relocation fields resolved"
      % (sum(r["end"] - r["start"] for r in records), sum(len(r["relocations"]) for r in records)))
