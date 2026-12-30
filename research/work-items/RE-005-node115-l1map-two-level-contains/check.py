"""Compare node #115 0x37141b0 (key membership) and 0x36ca940 (key to address) of a two-level L1Map store
with a rustc 1.95.0 candidate.

Static only: the pinned ELF is read as data; the candidate is built offline with cargo +1.95.0 (ThinLTO).
Usage: python3 research/work-items/RE-005-node115-l1map-two-level-contains/check.py [--write] [--control]
"""
import hashlib, importlib.util, json, os, re, shutil, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
EDG = ROOT / "research/work-items/RE-005-node115-error-drop-glue"
spec = importlib.util.spec_from_file_location("edg_check", EDG / "check.py")
E = importlib.util.module_from_spec(spec)
spec.loader.exec_module(E)
TARGETS = [("l1_two_level_contains", 0x37141b0, 0x371438a), ("key_to_address", 0x36ca940, 0x36cab86)]
ERROR_DROP = 0x36dae30
MEMCMP_GOT = 0x64dfb50
RTYPE = {"R_X86_64_PC32": 2, "R_X86_64_PLT32": 4, "R_X86_64_GOTPCREL": 9}


def expected_tags(words):
    sys.path.insert(0, str(EDG))
    import gen
    base = gen.render()
    assert "E0([u64; 11])" in base
    return base.replace("E0([u64; 11])", "E0([u64; %d])" % words)


def build(words, td):
    d = Path(td)
    shutil.copytree(HERE / "candidate", d / "p")
    (d / "p/src/tags.rs").write_text(expected_tags(words), encoding="utf-8")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q"], cwd=d / "p", check=True,
                   env=dict(os.environ, CARGO_TARGET_DIR=str(d / "t"), RUSTFLAGS="--cap-lints=allow"))
    (d / "x").mkdir()
    subprocess.run(["ar", "x", str(d / "t/release/libnode115_l1c.a")], cwd=d / "x", check=True)
    syms = {}
    for o in sorted((d / "x").glob("node115_l1c-*.o")):
        for l in E.sh("nm", "-S", "--defined-only", str(o)).splitlines():
            p = l.split()
            if len(p) == 4:
                syms.setdefault(p[3], (str(o), int(p[1], 16)))
    return syms


def masked(obj, sym, t):
    c = E.secbytes(obj, ".text." + sym)
    mask = {i for r in E.relocs(obj, ".text." + sym) for i in range(r[0], r[0] + 4)}
    bad = [i for i in range(min(len(c), len(t))) if c[i] != t[i] and i not in mask]
    return c, mask, bad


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
    dests = []
    for off, ty, name, add in rel:
        dest = lo + off + 4 + int.from_bytes(t[off:off + 4], "little", signed=True)
        if ty == "R_X86_64_GOTPCREL":
            assert name == "memcmp" and dest == MEMCMP_GOT, (hex(off), name, hex(dest))
            print("  +%#x GOTPCREL memcmp, target field resolves to GOT slot %#x" % (off, dest))
            dests.append(dict(offset=off, type=ty, target="%#x" % dest, symbol="GOT slot for memcmp"))
            continue
        assert ty == "R_X86_64_PLT32" and add == -4, (off, ty, add)
        if name.startswith(".text."):
            name = name[len(".text."):]
        cobj, csize = syms[name]
        cc, cmask, cbad = masked(cobj, name, E.rd(dest, csize))
        assert len(cc) == csize and not cbad, (name, cbad[:8])
        if "drop_in_place" in name:
            assert dest == ERROR_DROP
        short = re.sub(r"17h[0-9a-f]{16}E$", "", name)
        print("  +%#x PLT32 to %#x: candidate callee %s (%d B, %d relocation bytes) equals the target bytes there outside relocations" % (
            off, dest, short, csize, len(cmask)))
        dests.append(dict(offset=off, type=ty, target="%#x" % dest, symbol=short, callee_bytes=csize))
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
    if hashlib.sha256(E.BLOB).hexdigest() != E.SHA:
        raise SystemExit("wrong ELF")
    E.segs()
    if (HERE / "candidate/src/tags.rs").read_text(encoding="utf-8") != expected_tags(14):
        raise SystemExit("candidate/src/tags.rs differs from the error-drop gen.py model with E0([u64; 14])")
    print("ELF", E.SHA)
    print("rustc", E.sh("rustc", "+1.95.0", "--version").strip())
    print("tags.rs = RE-005-node115-error-drop-glue gen.py model, E0([u64; 11]) replaced by E0([u64; 14]): size_of::<Error>() 0x78")
    print("l1_map.rs sha256", hashlib.sha256((HERE / "candidate/src/l1_map.rs").read_bytes()).hexdigest())
    if "--control" in sys.argv:
        for words in (13, 15):
            with tempfile.TemporaryDirectory() as td:
                syms = build(words, td)
                for sym, lo, hi in TARGETS:
                    t = E.rd(lo, hi - lo)
                    obj, size = syms[sym]
                    c, mask, bad = masked(obj, sym, t)
                    print("== control E0([u64; %d]), size_of::<Error>() %#x, %s: candidate %d B vs target %d B, %d differing non-relocation bytes in the common prefix" % (
                        words, 8 * words + 8, sym, size, len(t), len(bad)))
                    assert size != len(t) or bad
    records, bodies = [], bytearray()
    frames_t = E.sh("readelf", "--debug-dump=frames-interp", str(E.ELF))
    with tempfile.TemporaryDirectory() as td:
        syms = build(14, td)
        for sym, lo, hi in TARGETS:
            prove(syms, sym, lo, hi, frames_t, records, bodies)
    if "--write" in sys.argv:
        (HERE / "bodies.bin").write_bytes(bytes(bodies))
        (HERE / "records.json").write_text(json.dumps(dict(target=str(E.ELF.relative_to(ROOT)), sha256=E.SHA, source="bodies.bin",
                                                           records=records), indent=1) + chr(10), encoding="utf-8")
    else:
        assert (HERE / "bodies.bin").read_bytes() == bytes(bodies), "bodies.bin differs from this build"
        print("bodies.bin equals the rebuilt bodies (%d bytes)" % len(bodies))


if __name__ == "__main__":
    main()
