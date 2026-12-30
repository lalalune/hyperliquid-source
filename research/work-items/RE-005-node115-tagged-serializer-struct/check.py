"""Compare node #115 TaggedSerializer::serialize_struct (serde_json Vec<u8> writer, CompactFormatter)
at 0x5115e30 and 0x26101a0 with a rustc 1.95.0 candidate.

Static only: the pinned ELF is read as data; the candidate is built offline with cargo +1.95.0 (ThinLTO, 2 CGUs).
Usage: python3 research/work-items/RE-005-node115-tagged-serializer-struct/check.py [--write]
"""
import hashlib, importlib.util, json, os, re, shutil, struct, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
EDG = ROOT / "research/work-items/RE-005-node115-error-drop-glue"
spec = importlib.util.spec_from_file_location("edg_check", EDG / "check.py")
E = importlib.util.module_from_spec(spec)
spec.loader.exec_module(E)
TARGETS = [(0x5115e30, 0x5116003), (0x26101a0, 0x2610373)]
PRETTY = [(0x5116100, 784), (0x260fcc0, 784)]
RTYPE = {"R_X86_64_PC32": 2, "R_X86_64_PLT32": 4, "R_X86_64_GOTPCREL": 9}
TAG = "TaggedSerializer"


def build(td):
    d = Path(td)
    shutil.copytree(HERE / "candidate", d / "p")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q"], cwd=d / "p", check=True,
                   env=dict(os.environ, CARGO_TARGET_DIR=str(d / "t"), RUSTFLAGS="-C save-temps --cap-lints=allow"))
    syms = {}
    for o in sorted((d / "t/release/deps").glob("aw_tagged-*.rcgu.o")):
        if o.read_bytes()[:4] != b"\x7fELF":
            continue
        for l in E.sh("nm", "-S", "--defined-only", str(o)).splitlines():
            p = l.split()
            if len(p) == 4 and p[2] in "TtWw":
                syms.setdefault(p[3], (str(o), int(p[1], 16)))
    return syms


def dynrel():
    out = {}
    for l in E.sh("readelf", "-rW", str(E.ELF)).splitlines():
        p = l.split()
        if len(p) >= 4 and re.match(r"^[0-9a-f]{16}$", p[0]):
            if p[2] == "R_X86_64_RELATIVE":
                out[int(p[0], 16)] = ("RELATIVE", int(p[3], 16))
            elif p[2] == "R_X86_64_GLOB_DAT":
                out[int(p[0], 16)] = ("GLOB_DAT", p[4].split("@")[0])
            elif p[2] == "R_X86_64_JUMP_SLOT":
                out[int(p[0], 16)] = ("JUMP_SLOT", p[4].split("@")[0])
    return out


def symtab(obj):
    secs = {}
    for l in E.sh("readelf", "-SW", obj).splitlines():
        m = re.match(r"^\s*\[\s*(\d+)\]\s+(\S+)", l)
        if m:
            secs[m.group(1)] = m.group(2)
    st = {}
    for l in E.sh("readelf", "-sW", obj).splitlines():
        p = l.split()
        if len(p) >= 8 and p[0].endswith(":") and p[0][:-1].isdigit():
            st[p[7]] = (int(p[1], 16), secs.get(p[6]))
    return st


def registry():
    out = {}
    for f in sorted((ROOT / "research/byte-windows").glob("*.json")) + [ROOT / "research/byte-windows.json"]:
        for w in json.loads(f.read_text(encoding="utf-8")).get("windows", []):
            if isinstance(w.get("start"), int) and w.get("target", "node115") == "node115":
                out[w["start"]] = w
    return out


def masked(obj, sym, t):
    c = E.secbytes(obj, ".text." + sym)
    mask = {i for r in E.relocs(obj, ".text." + sym) for i in range(r[0], r[0] + 4)}
    bad = [i for i in range(min(len(c), len(t))) if c[i] != t[i] and i not in mask]
    return c, mask, bad


def location(obj, sec, t_va):
    """Compare a core::panic::Location (ptr, len, line, col) in the candidate with the target."""
    cb = E.secbytes(obj, sec)
    (r,) = E.relocs(obj, sec)
    st = symtab(obj)
    val, ssec = st[r[2]] if r[2] in st else (0, r[2])
    cstr = E.secbytes(obj, ssec)[val + r[3]:val + r[3] + struct.unpack("<Q", cb[8:16])[0]]
    tb = E.rd(t_va, 24)
    rel = DYN[t_va]
    assert rel[0] == "RELATIVE"
    tstr = E.rd(rel[1], struct.unpack("<Q", tb[8:16])[0])
    rel_c = re.sub(rb"^.*/serde-1\.0\.229/", b"serde/", cstr)
    rel_t = re.sub(rb"^.*/z_vendor/serde/", b"serde/", tstr)
    assert cb[16:24] == tb[16:24] and rel_c == rel_t, (cb[8:24].hex(), tb[8:24].hex(), cstr, tstr)
    line, col = struct.unpack("<II", tb[16:24])
    return "Location line %d column %d equal; file %s in #115, %s in the candidate (same crate-relative path %s)" % (
        line, col, tstr.decode(), cstr.decode(), rel_t.decode())


def prove(syms, sym, lo, hi, frames_t, records, bodies):
    t = E.rd(lo, hi - lo)
    obj, size = syms[sym]
    sec = ".text." + sym
    c = E.secbytes(obj, sec)
    E.compare("%s %#x" % (sym, lo), t, c)
    rel = E.relocs(obj, sec)
    mask = {i for r in rel for i in range(r[0], r[0] + 4)}
    raw = [i for i in range(len(t)) if i >= len(c) or t[i] != c[i]]
    bad = [i for i in raw if i not in mask]
    print("== %#x..%#x proof: %d/%d bytes raw-equal; %d relocation fields (%d bytes); outside them %d/%d equal" % (
        lo, hi, len(t) - len(raw), len(t), len(rel), len(mask), len(t) - len(mask) - len(bad), len(t) - len(mask)))
    assert len(c) == len(t) and not bad
    st = symtab(obj)
    dests = []
    for off, ty, name, add in rel:
        dest = lo + off + 4 + int.from_bytes(t[off:off + 4], "little", signed=True)
        if ty == "R_X86_64_GOTPCREL":
            kind, what = DYN[dest]
            if kind == "GLOB_DAT":
                assert what == name, (name, what)
                desc = "GOT slot %#x GLOB_DAT %s" % (dest, what)
            else:
                short = re.sub(r"17h[0-9a-f]{16}E$", "", name)
                desc = "GOT slot %#x RELATIVE -> %#x (candidate import %s)" % (dest, what, short)
                if name in syms:
                    cc, cm, cbad = masked(syms[name][0], name, E.rd(what, syms[name][1]))
                    assert not cbad
                    desc += ", candidate body equal outside relocations"
            print("  +%#x GOTPCREL %s" % (off, desc))
            dests.append(dict(offset=off, type=ty, target="%#x" % dest, symbol=desc))
            continue
        if ty == "R_X86_64_PLT32":
            assert add == -4
            n = name[len(".text."):] if name.startswith(".text.") else name
            if n not in syms:  # undefined in the candidate objects: a dynamic import reached through a .plt stub
                stub = E.rd(dest, 6)
                assert stub[:2] == bytes([0xff, 0x25]), (hex(dest), n, stub.hex())
                slot = dest + 6 + int.from_bytes(stub[2:6], "little", signed=True)
                assert DYN.get(slot) == ("JUMP_SLOT", n), (hex(slot), DYN.get(slot), n)
                desc = "PLT stub %#x jmp [GOT %#x] JUMP_SLOT %s (same external symbol as the candidate)" % (dest, slot, n)
                print("  +%#x PLT32 to %#x: %s" % (off, dest, desc))
                dests.append(dict(offset=off, type=ty, target="%#x" % dest, symbol=desc))
                continue
            cobj, csize = syms[n]
            short = re.sub(r"17h[0-9a-f]{16}E(\.llvm\.\d+)?$", "", n)
            w = REG.get(dest)
            if w is None:
                assert dest in FDES, (hex(dest), n)
                how = "NOT proven: unregistered FDE %#x..%#x (%d B); candidate %s is %d B" % (dest, FDES[dest], FDES[dest] - dest, short, csize)
                print("  +%#x PLT32 to %#x: %s" % (off, dest, how))
                dests.append(dict(offset=off, type=ty, target="%#x" % dest, symbol=short, callee_body_equal=False, registered_window=None,
                                  fde_bytes=FDES[dest] - dest))
                continue
            cc, cmask, cbad = masked(cobj, n, E.rd(dest, w["end"] - dest))
            if len(cc) == w["end"] - dest and not cbad:
                how = "candidate callee %s (%d B) equals the target bytes there outside relocations" % (short, csize)
                equal = True
            else:
                lab = re.sub(r"17h[0-9a-f]{16}E", "", w["label"].split()[-1])
                assert re.sub(r"\.llvm\.\d+$", "", short).startswith(lab) and len(lab) >= 40, (w["label"], short)  # registry labels may be truncated
                how = ("NOT body-equal here: candidate %s is %d B, target %d B; destination is the start of registered window %s "
                       "(%s, same mangled path)" % (short, csize, w["end"] - dest, w["id"], w["label"]))
                equal = False
            print("  +%#x PLT32 to %#x: %s; registered window %s" % (off, dest, how, w["id"]))
            dests.append(dict(offset=off, type=ty, target="%#x" % dest, symbol=short, callee_body_equal=equal, registered_window=w["id"]))
            continue
        assert ty == "R_X86_64_PC32" and add == -4, (off, ty, add)
        if name.startswith(".LCPI"):
            val, ssec = st[name]
            cv = E.secbytes(obj, ssec)[val:val + 16]
            assert E.rd(dest, 16) == cv, (name, cv)
            desc = "16-byte constant %r equal" % cv.decode()
        else:
            desc = location(obj, name, dest)
        print("  +%#x PC32 to %#x: %s" % (off, dest, desc))
        dests.append(dict(offset=off, type=ty, target="%#x" % dest, symbol=desc))
    frames_c = E.sh("readelf", "--debug-dump=frames-interp", obj)
    ft, fc = E.fde_rows(frames_t, lo, hi), E.fde_rows(frames_c, 0, hi - lo)
    assert len(ft) == 1 and ft[0] in fc
    print("  CFI: target FDE %d rows equal to a candidate FDE: %s" % (len(ft[0]), " | ".join(ft[0])))
    print("  " + E.lsda(obj, sym, lo))
    records.append(dict(start=lo, end=hi, va="%#x" % lo, symbol=sym, source_offset=len(bodies),
                        source_body_sha256=hashlib.sha256(c).hexdigest(), target_body_sha256=hashlib.sha256(t).hexdigest(),
                        relocations=[dict(offset=o_, width=4, type=RTYPE[ty_], addend=a_) for o_, ty_, _, a_ in rel],
                        destinations=dests, bytes=len(t), raw_equal_bytes=len(t) - len(raw), relocation_bytes=len(mask),
                        non_relocation_bytes=len(t) - len(mask), equal_non_relocation_bytes=len(t) - len(mask),
                        raw_equal=not raw, relocation_qualified=True, raw_difference_offsets=raw,
                        non_relocation_difference_offsets=[]))
    bodies.extend(c)


def main():
    global DYN, REG, FDES
    if hashlib.sha256(E.BLOB).hexdigest() != E.SHA:
        raise SystemExit("wrong ELF")
    E.segs()
    print("ELF", E.SHA)
    print("rustc", E.sh("rustc", "+1.95.0", "--version").strip())
    print("main.rs sha256", hashlib.sha256((HERE / "candidate/src/main.rs").read_bytes()).hexdigest())
    DYN = dynrel()
    REG = registry()
    sys.path.insert(0, str(ROOT / "tools"))
    import fde_extents
    FDES = {x["start"]: x["end"] for x in fde_extents.fde_extents(E.BLOB)[1]}
    frames_t = E.sh("readelf", "--debug-dump=frames-interp", str(E.ELF))
    records, bodies = [], bytearray()
    with tempfile.TemporaryDirectory() as td:
        syms = build(td)
        tag = sorted((s, v[1]) for s, v in syms.items() if TAG in s and "serialize_struct" in s)
        print("candidate TaggedSerializer::serialize_struct copies:", ", ".join("%d B" % n for _, n in tag))
        (sym,) = [s for s, n in tag if n == 467]
        for lo, hi in TARGETS:
            prove(syms, sym, lo, hi, frames_t, records, bodies)
        for va, n in PRETTY:
            for s, cn in tag:
                if cn != 467:
                    E.compare("NOT MATCHED: PrettyFormatter copy %#x (%d B) vs candidate %d B" % (va, n, cn), E.rd(va, n), E.secbytes(syms[s][0], ".text." + s))
    if "--write" in sys.argv:
        (HERE / "bodies.bin").write_bytes(bodies)
        (HERE / "records.json").write_text(json.dumps(dict(target_sha256=E.SHA, records=records), indent=1) + "\n", encoding="utf-8")
    tot = sum(r["bytes"] for r in records)
    print("TOTAL %d functions, %d bytes, all equal outside relocations" % (len(records), tot))


if __name__ == "__main__":
    main()
