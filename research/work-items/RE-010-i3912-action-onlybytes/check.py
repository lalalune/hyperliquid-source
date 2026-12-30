"""Compare the rmp-serde OnlyBytes probe of Action::serialize with node #115 0x36b1570..0x36b15ff and its
SpotDeployAction callee 0x3b5a620..0x3b5a623.

Static only: the pinned ELF is read as data; the candidate is built offline with cargo +1.95.0 (ThinLTO,
2 codegen units, feature inline-maps) from harness/, a copy of RE-010-alt-action-serializers/harness plus
one ForceAll tuple caller. Usage: python3 check.py [--write]
"""
import glob, hashlib, json, os, re, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT)
ELF = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TRIPLE = "x86_64-unknown-linux-gnu"
FIXED = Path("/tmp/node115-i3912-action-onlybytes")
UNITS, FEATURES = 2, "inline-maps"
PROBE = ("node115_alt_trading_action_serialize..Action$GT$9serialize", 0x36b1570, 0x36b15ff)
CHILD = ("node115_alt_trading_action_serialize..deploy..spot_deploy..SpotDeployAction$GT$9serialize", 0x3b5a620, 0x3b5a623)
STRINGS = {0x2F: b"Action", 0x44: b"SpotDeploy", 0x59: b"type", 0x6E: b"spotDeploy"}
RTYPE = {"R_X86_64_PC32": 2, "R_X86_64_PLT32": 4, "R_X86_64_GOTPCREL": 9}
Q = chr(39)
RECORDS, BODIES = [], bytearray()


def sh(*a, **k):
    return subprocess.check_output(list(a), text=True, **k)


def segs():
    out = []
    for l in sh("readelf", "-lW", str(ELF)).splitlines():
        p = l.split()
        if p and p[0] == "LOAD":
            out.append((int(p[2], 16), int(p[4], 16), int(p[1], 16)))
    return out


def read(blob, sg, va, n):
    for v, fs, o in sg:
        if v <= va and va + n <= v + fs:
            return blob[va - v + o:va - v + o + n]
    raise SystemExit("unmapped %#x" % va)


def section(obj, sec, tmp):
    f = Path(tmp) / "s.bin"
    subprocess.run(["objcopy", "-O", "binary", "--only-section=" + sec, obj, str(f)], check=True)
    return f.read_bytes()


def relocs(obj, sec):
    rel, cur = [], None
    for l in sh("readelf", "-rW", obj).splitlines():
        if l.startswith("Relocation section"):
            cur = l.split(Q)[1]
        elif cur == ".rela" + sec and re.match(r"^[0-9a-f]{16} ", l):
            p = l.split()
            rel.append((int(p[0], 16), p[2], p[4], int(p[-1], 16) if p[-2] == "+" else -int(p[-1], 16)))
    return rel


def symbols(objs):
    syms = {}
    for o in objs:
        for l in sh("objdump", "-t", o).splitlines():
            m = re.match(r"^([0-9a-f]{16}) .{7} (\S+)\s+([0-9a-f]{16})\s+(?:\.hidden\s+)?(\S+)", l)
            if m and m.group(2) != "*UND*":
                syms.setdefault(m.group(4), (o, m.group(2), int(m.group(1), 16), int(m.group(3), 16)))
    return syms


def fde_rows(text, pat):
    lines = text.splitlines()
    for i, l in enumerate(lines):
        if "FDE" in l and re.search(pat, l):
            rows = []
            for r in lines[i + 1:]:
                if not r.strip():
                    break
                if re.match(r"^[0-9a-f]{8,} ", r.strip()):
                    rows.append(r.strip())
            return rows
    raise SystemExit("FDE not found: " + pat)


def build(tmp):
    if FIXED.is_symlink() and FIXED.resolve() == ROOT:
        FIXED.unlink()
    FIXED.symlink_to(ROOT)
    try:
        env = dict(os.environ, RUSTFLAGS="-C save-temps", CARGO_TARGET_DIR=str(Path(tmp) / "t"), CARGO_INCREMENTAL="0",
                   CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(UNITS))
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--target", TRIPLE, "--bin",
                        "alt-action-harness", "--manifest-path", str(FIXED / REL / "harness/Cargo.toml"), "--features",
                        FEATURES], check=True, env=env)
    finally:
        FIXED.unlink()
    objs = []
    for o in sorted(glob.glob(str(Path(tmp) / "t" / TRIPLE / "release/deps/alt_action_harness-*.o"))):
        if Path(o).read_bytes()[:4] == b"\x7fELF":
            objs.append(o)
    return objs


def compare(blob, sg, objs, syms, tmp, pat, S, E, frames):
    print(chr(10) + "== %#x..%#x %s" % (S, E, pat))
    hits = sorted({(o, int(r[1], 16), r[3]) for o in objs for r in (l.split() for l in sh("nm", "-S", "--defined-only", o).splitlines())
                   if len(r) == 4 and pat in r[3]})
    print("candidate instances (size):", sorted(h[1] for h in hits))
    sized = [h for h in hits if h[1] == E - S]
    assert len(sized) == 1, sized
    obj, size, sym = sized[0]
    t = read(blob, sg, S, E - S)
    c = section(obj, ".text." + sym, tmp)
    rel = relocs(obj, ".text." + sym)
    mask = {i for r in rel for i in range(r[0], r[0] + 4)}
    raw = [i for i in range(len(t)) if t[i] != c[i]]
    bad = [i for i in raw if i not in mask]
    print("text bytes %d/%d raw-equal; outside %d relocation fields %d/%d equal" % (len(t) - len(raw), len(t), len(rel), len(t) - len(mask) - len(bad), len(t) - len(mask)))
    assert len(c) == len(t) and not bad
    dests = []
    for off, ty, name, add in rel:
        dest = S + off + 4 + int.from_bytes(t[off:off + 4], "little", signed=True)
        if ty == "R_X86_64_PC32":
            want = STRINGS[off]
            dobj, dsec, val, _ = syms[name] if name in syms else (obj, name, 0, 0)
            cref = section(dobj, dsec if dsec != "*ABS*" else name, tmp)[val + add + 4:val + add + 4 + len(want)]
            tref = read(blob, sg, dest, len(want))
            print("  %#04x PC32  -> %#x  target %r candidate %r" % (off, dest, tref, cref))
            assert tref == want and cref == want
            note = want.decode()
        else:
            assert ty == "R_X86_64_PLT32" and CHILD[0] in name and dest == CHILD[1], (ty, name, hex(dest))
            print("  %#04x PLT32 -> %#x  %s" % (off, dest, name[:100]))
            note = "SpotDeployAction OnlyBytes probe"
        dests.append(dict(offset=off, type=ty, target="%#x" % dest, referent=note))
    crow = fde_rows(sh("readelf", "--debug-dump=frames-interp", obj), "pc=0+[.][.]0+%x(?![0-9a-f])" % (E - S))
    trow = fde_rows(frames, "pc=0*%x[.][.]0*%x(?![0-9a-f])" % (S, E))
    norm = lambda rows: ["%x %s" % (int(r.split()[0], 16) - int(rows[0].split()[0], 16), " ".join(r.split()[1:])) for r in rows]
    print("CFI rows target %d candidate %d; equal after rebasing pc: %s" % (len(trow), len(crow), norm(trow) == norm(crow)))
    assert norm(trow) == norm(crow)
    lsda = (".gcc_except_table." + sym) in sh("objdump", "-h", obj)
    print("candidate LSDA section present:", lsda)
    assert not lsda
    RECORDS.append(dict(start=S, end=E, va="%#x" % S, symbol=sym, source_offset=len(BODIES),
                        source_body_sha256=hashlib.sha256(c).hexdigest(), target_body_sha256=hashlib.sha256(t).hexdigest(),
                        relocations=[dict(offset=o_, width=4, type=RTYPE[ty], addend=a_) for o_, ty, _, a_ in rel],
                        destinations=dests, bytes=len(t), raw_equal_bytes=len(t) - len(raw), relocation_bytes=len(mask),
                        non_relocation_bytes=len(t) - len(mask), equal_non_relocation_bytes=len(t) - len(mask),
                        raw_equal=not raw, relocation_qualified=True, raw_difference_offsets=raw,
                        non_relocation_difference_offsets=[]))
    BODIES.extend(c)


def main():
    blob = ELF.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == SHA
    print(SHA, sh("rustc", "+1.95.0", "--version").strip())
    sg = segs()
    frames = sh("readelf", "--debug-dump=frames-interp", str(ELF))
    with tempfile.TemporaryDirectory() as tmp:
        objs = build(tmp)
        print("objects:", len(objs))
        syms = symbols(objs)
        for pat, s_, e_ in (PROBE, CHILD):
            compare(blob, sg, objs, syms, tmp, pat, s_, e_, frames)
    if "--write" in sys.argv:
        (HERE / "bodies.bin").write_bytes(bytes(BODIES))
        (HERE / "records.json").write_text(json.dumps(dict(target=str(ELF.relative_to(ROOT)), sha256=SHA, source="bodies.bin", records=RECORDS), indent=1) + chr(10), encoding="utf-8")
    print(chr(10) + "OK: both functions equal outside relocation fields")


main()
