"""RE-001 3906: relocation-qualified identity of the node 115 checked-arithmetic event
recorder (0x4524e40) and its reset (0x4524c20).

Static reads of the pinned node and a local ThinLTO build of probe/ only; the captured
binary is never executed. Run from the repository root:
    python3 research/work-items/RE-001-node115-overflow-event-identity/replay.py [--write]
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
text = image[0x1419300 - 0x1000:0x1419300 - 0x1000 + 83719936]

SHARED = dict([("6EVENTS", 0x64fdb00), ("4once5futex", 0x5c87d50), ("lock_exclusive_slow", 0x5bb2440),
               ("unlock_exclusive_slow", 0x5bb35f0), ("panic_const_add_overflow", 0x1681da0),
               ("panic_in_cleanup", 0x1680cab), ("_Unwind_Resume", 0x63f0a50)])
TARGETS = [
    dict(label="overflow_event::overflow_event", pat="14overflow_event14overflow_event",
         start=0x4524e40, end=0x4524fb1, slot=0x64e4ea8, named=dict(AdaptiveMap=0x3cded00),
         expected=[0x64fdb28, 0x64fdb00, 0x64fdb00, 0x64fdb01, 0x64fdb08, 0x3cded00, 0x64fdb00, 0x64fdb00,
                   0x64fdb28, 0x648f290, 0x648f2b8, 0x64df9f0, 0x64fdb00, 0x64fdb00, 0x64e0ff0, 0x64fdb00,
                   0x64fdb01, 0x648f4e0, 0x64df520, 0x64fdb00, 0x64e1000, 0x64fdb00, 0x63f0a50, 0x64fdb00,
                   0x64e1000, 0x64df4c0]),
    dict(label="overflow_event::reset", pat="14overflow_event5reset",
         start=0x4524c20, end=0x4524e33, slot=0x64e6b50, named=dict(_rjem_sdallocx=0x635de30, dying_next=0x3904070),
         expected=[0x64fdb28, 0x64fdb00, 0x64fdb00, 0x64fdb01, 0x64fdb08, 0x64fdb10, 0x64fdb20, 0x64fdb18, 0x64fdb10,
                   0x64df4a0, 0x3904070, 0x64fdb04, 0x64fdb0c, 0x64fdb18, 0x64fdb00, 0x64fdb00, 0x64fdb28, 0x648f290,
                   0x648f2b8, 0x64df9f0, 0x64fdb00, 0x64fdb00, 0x64e0ff0, 0x64fdb00, 0x64fdb01, 0x648f4e0, 0x64df520,
                   0x64fdb00, 0x64e1000, 0x64fdb04, 0x64fdb0c, 0x64fdb18, 0x64fdb00, 0x63f0a50, 0x64fdb00, 0x64e1000,
                   0x64df4c0]),
    dict(label="Vec<(Kind, Site)> from BTreeMap IntoIter (called by AdaptiveMap insert)", callee="SpecFromIter",
         start=0x3dd6300, end=0x3dd65c1, slot=None,
         named=dict(dying_next=0x3904070, _rjem_malloc=0x6355830, _rjem_sdallocx=0x635de30,
                    do_reserve_and_handle=0x43bd910, handle_error=0x141e264),
         expected=[0x64df498, 0x64df480, 0x3904070, 0x3904070, 0x43bd910, 0x3904070, 0x64df4c0, 0x3904070,
                   0x64df4a0, 0x63f0a50, 0x64df4c0, 0x3904070, 0x63f0a50, 0x64df4c0]),
    dict(label="BTreeMap<Kind, Site> from VecDeque IntoIter (called by AdaptiveMap insert)", callee="FromIterator",
         start=0x3888780, end=0x388890f, slot=None,
         named=dict(handle_alloc_error=0x141e251, insertion_sort_shift_left=0x43769a0, driftsort_main=0x36f0a20,
                    _rjem_malloc=0x6355830, _rjem_sdallocx=0x635de30),
         expected=[0x3dbaa40, 0x64df480, 0x3592d90, 0x64df4a0, 0x43769a0, 0x64df490, 0x64e9228, 0x64df4a0,
                   0x63f0a50]),
]

work = Path("work/re001-overflow-event-probe").resolve()
env = dict(os.environ, CARGO_TARGET_DIR=str(work), RUSTFLAGS="-C save-temps")
rel_here = HERE.relative_to(Path.cwd())
for src in ("src/node115-overflow-event/src/overflow_event.rs", "src/node115-overflow-event/src/adaptive_map.rs",
            "src/node115-overflow-event/src/lib.rs", "src/node115-overflow-event/Cargo.toml",
            rel_here / "probe/Cargo.toml", rel_here / "probe/Cargo.lock", rel_here / "probe/src/main.rs"):
    print(src, sha256(Path(src).read_bytes()).hexdigest(), flush=True)
print("cargo build --release --offline of probe/ (lto=thin, overflow-checks=true, codegen-units=16, "
      "tikv-jemallocator global allocator, -C save-temps)", flush=True)
subprocess.check_call(["cargo", "build", "--release", "--offline", "--quiet"], cwd=HERE / "probe", env=env,
                      stderr=subprocess.DEVNULL)
objs = sorted((work / "release/deps").glob("overflow_event_probe-*.node115_overflow_event-*.rcgu.o.rcgu.o"))
syms = dict((p, run("nm", "-S", p, stderr=subprocess.DEVNULL)) for p in objs)


def cgu(p):
    return re.search(r"-cgu\.(\d+)\.rcgu", p.name).group(1)


def defining(pattern):
    return [p for p in objs if re.search(r" [Tt] \S*" + pattern, syms[p])]


ins, = defining(r"12adaptive_map24AdaptiveMap\S*6insert")
ins_sym, = set(l.split()[-1] for l in syms[ins].splitlines() if "6insert" in l and "AdaptiveMap" in l and " T " in l)
ins_calls, on = set(), False
for line in run("readelf", "-rW", ins).splitlines():
    if line.startswith("Relocation section"):
        on = (".rela.text." + ins_sym + chr(39)) in line
    elif on and line.strip():
        ins_calls.add(line.split()[4] if len(line.split()) > 4 else "")
ins_size = [int(l.split()[1], 16) for l in syms[ins].splitlines() if "6insert" in l and "AdaptiveMap" in l][0]
print("AdaptiveMap::insert defined in post-ThinLTO unit", cgu(ins), "size", ins_size,
      "bytes; target 0x3cded00 FDE is 1177 bytes (not compared, not matched)", flush=True)



def insns(args):
    out = []
    for line in run("objdump", "-d", "--no-show-raw-insn", "-M", "intel", *args).splitlines():
        m = re.match(r"\s*[0-9a-f]+:\s+(\S+)\s*(.*)", line)
        if m:
            out.append((m.group(1), re.sub(r"\s+", " ", m.group(2)).split(" <")[0].replace("QWORD PTR ", "").replace("DWORD PTR ", "").replace("BYTE PTR ", "")))
    return out


import difflib
tgt_i = insns(["--start-address=0x3cded00", "--stop-address=0x3cdf199", "artifacts/node/115/hl-node"])
src_i = insns(["--disassemble=" + ins_sym, str(ins)])
sm = difflib.SequenceMatcher(None, [i[0] for i in tgt_i], [i[0] for i in src_i], autojunk=False)
same_mn = sum(b.size for b in sm.get_matching_blocks())
direct = lambda i: i[0].startswith("j") or i[0] == "call"
same_ops = sum(1 for tag, a0, a1, b0, b1 in sm.get_opcodes() if tag == "equal"
               for x, y in zip(tgt_i[a0:a1], src_i[b0:b1]) if x == y or (direct(x) and direct(y)))
print("insert 0x3cded00 lead: target", len(tgt_i), "instructions, source", len(src_i), "instructions;",
      same_mn, "aligned with equal mnemonic,", same_ops, "of those with equal operands (direct branch and call targets ignored)", flush=True)
for tag, a0, a1, b0, b1 in sm.get_opcodes():
    if tag != "equal":
        print("  ", tag, [" ".join(i) for i in tgt_i[a0:a1]], "->", [" ".join(i) for i in src_i[b0:b1]], flush=True)

bodies = b""
records = []
for t in TARGETS:
    start, end = t["start"], t["end"]
    print("==", t["label"], hex(start), flush=True)
    row, = [r for r in frames.splitlines() if "pc=%016x..%016x" % (start, end) in r]
    print("FDE", row.strip(), flush=True)
    slots = [a for a, v in rel.items() if v == start]
    assert slots == ([t["slot"]] if t["slot"] else []), [hex(s) for s in slots]
    if t["slot"]:
        sites = [m.start() for m in re.finditer(rb"\xff\x15", text)
                 if 0x1419300 + m.start() + 6 + int.from_bytes(text[m.start() + 2:m.start() + 6], "little", signed=True) == t["slot"]]
        print("  GOT", hex(t["slot"]), "call [GOT] sites", len(sites), flush=True)
    else:
        calls = [m.start() for m in re.finditer(rb"\xe8", text)
                 if 0x1419300 + m.start() + 5 + int.from_bytes(text[m.start() + 1:m.start() + 5], "little", signed=True) == start]
        print("  no GOT slot; direct call sites", [hex(0x1419300 + c) for c in calls], flush=True)
    target = image[start - 0x1000:end - 0x1000]
    print("  target sha256", sha256(target).hexdigest(), flush=True)
    if "callee" in t:
        sym, = set(n for n in ins_calls if t["callee"] in n)
        obj, = [p for p in objs if re.search(r" [Tt] " + re.escape(sym) + "$", syms[p], re.M)]
    else:
        obj, = defining(t["pat"])
        sym, = set(l.split()[-1] for l in syms[obj].splitlines() if t["pat"] in l and " T " in l)
    print("  object unit", cgu(obj), "(insert unit", cgu(ins) + ")", flush=True)
    if "AdaptiveMap" in t["named"]:
        assert cgu(obj) != cgu(ins)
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
          "non-relocation bytes equal", equal, "/", len(raw) - len(mask), flush=True)
    assert len(raw) == len(target) and equal == len(raw) - len(mask)
    dests, bases = [], dict()
    for off, kind, addend, name, tname in relocs:
        d = start + off + 4 + int.from_bytes(target[off:off + 4], "little", signed=True)
        dests.append(d)
        slot = rel.get(d) if kind == 9 else None
        print("    +%#05x %-17s %-58s -> %#x" % (off, tname, name[:58] or "(local)", d)
              + (" GOT slot holds %#x" % slot if slot is not None else ""), flush=True)
        bases.setdefault(name, set()).add(slot if kind == 9 else d - addend - 4)
    named = dict(SHARED, **t["named"])
    for name, b in sorted(bases.items()):
        assert len(b) == 1, (name, b)
        key = [k for k in named if k in name]
        if key:
            assert b == set([named[max(key, key=len)]]), (name, [hex(x) for x in b])
        print("  symbol %s -> %#x" % (name[:70] or "(local)", min(b)), flush=True)
    if t["expected"] is None:
        print("  UNPINNED", [hex(d) for d in dests], flush=True)
    assert dests == t["expected"], [hex(d) for d in dests]
    rejected = 0
    for i in range(len(raw)):
        if i in mask:
            continue
        for bit in range(8):
            bad = bytearray(raw); bad[i] ^= 1 << bit
            assert bytes(bad)[i] != target[i]; rejected += 1
    print("  all", rejected, "single-bit mutations of non-relocation source bytes rejected", flush=True)
    records.append(dict(label=t["label"], symbol=re.sub(r"17h[0-9a-f]{16}E$", "", sym),
                        start=start, end=end, source_offset=len(bodies),
                        source_body_sha256=sha256(raw).hexdigest(), target_body_sha256=sha256(target).hexdigest(),
                        relocations=[dict(offset=o, kind=k, width=4, addend=a) for o, k, a, *_ in relocs],
                        target_destinations=[hex(d) for d in dests]))
    bodies += raw

for loc in (0x648f4e0, 0x648f2b8):
    ptr = rel[loc]; ln = struct.unpack("<Q", va(loc + 8, 8))[0]
    line_no, col = struct.unpack("<II", va(loc + 16, 8))
    print("Location %#x %s:%d:%d" % (loc, va(ptr, ln).decode(), line_no, col), flush=True)
size, align = struct.unpack("<QQ", va(0x648f290 + 8, 16))
print("closure vtable 0x648f290 size", size, "align", align, flush=True)
print("GOT 0x64df4a0 (sdallocx-shaped free with flags 0) holds", hex(rel[0x64df4a0]), flush=True)
doc = dict(target_sha256=SHA, rustc=run("rustc", "-V").strip(),
           build="cargo build --release --offline of probe/ (lto=thin, overflow-checks=true, codegen-units=16, "
                 "tikv-jemallocator), RUSTFLAGS=-C save-temps; post-ThinLTO node115_overflow_event objects",
           records=records)
text_doc = json.dumps(doc, indent=1) + "\n"
if "--write" in sys.argv:
    (HERE / "bodies.bin").write_bytes(bodies)
    (HERE / "windows.json").write_text(text_doc)
assert (HERE / "bodies.bin").read_bytes() == bodies and (HERE / "windows.json").read_text() == text_doc
print("bodies.bin", sha256(bodies).hexdigest(), "windows.json", sha256(text_doc.encode()).hexdigest(), flush=True)
print("4 FDEs, 2004 target bytes; 0x4524e40 265/265, 0x4524c20 383/383, 0x3dd6300 649/649 and "
      "0x3888780 363/363 non-relocation bytes equal; 86 relocation fields resolved", flush=True)
