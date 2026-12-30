"""Compare the two node #115 copies of <Unvalidated<Token> as Serialize>::serialize::<ContentSerializer<E>>
(0x50ba9f0, 0x469a670; 253 B each, the value passed by reference) with a rustc 1.95.0 candidate.

Static only: the pinned ELF is read as data; the candidate is built offline with cargo +1.95.0 (ThinLTO, 2 CGUs).
The proof routine is shared with RE-005-node115-tagged-serializer-struct/check.py.
Usage: python3 research/work-items/RE-005-node115-unvalidated-token-content/check.py [--write]
"""
import hashlib, importlib.util, json, os, re, shutil, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location("ts_check", ROOT / "research/work-items/RE-005-node115-tagged-serializer-struct/check.py")
TS = importlib.util.module_from_spec(spec)
spec.loader.exec_module(TS)
E = TS.E
TARGETS = [(0x50ba9f0, 0x50baaed), (0x469a670, 0x469a76d)]


def build(td):
    d = Path(td)
    shutil.copytree(HERE / "candidate", d / "p")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q"], cwd=d / "p", check=True,
                   env=dict(os.environ, CARGO_TARGET_DIR=str(d / "t"), RUSTFLAGS="-C save-temps --cap-lints=allow"))
    syms = {}
    for o in sorted((d / "t/release/deps").glob("aw_unvalidated_token-*.rcgu.o")):
        if o.read_bytes()[:4] != b"\x7fELF":
            continue
        OBJS.append(str(o))
        for l in E.sh("nm", "-S", "--defined-only", str(o)).splitlines():
            p = l.split()
            if len(p) == 4 and p[2] in "TtWw":
                syms.setdefault(p[3], (str(o), int(p[1], 16)))
    return syms


OBJS = []


def defsym(name):
    """(object, value, size, section) of a symbol defined in some candidate object (ThinLTO promotes anon constants)."""
    for obj in OBJS:
        secs = {}
        for l in E.sh("readelf", "-SW", obj).splitlines():
            m = re.match(r"^\s*\[\s*(\d+)\]\s+(\S+)", l)
            if m:
                secs[m.group(1)] = m.group(2)
        for l in E.sh("readelf", "-sW", obj).splitlines():
            p = l.split()
            if len(p) >= 8 and p[7] == name and p[6] in secs:
                return obj, int(p[1], 16), int(p[2]), secs[p[6]]
    raise KeyError(name)


def location(obj, name, t_va):
    """A panic Location (pointer relocation, crate-relative file compared) or a plain string constant."""
    o2, val, size, sec = defsym(name)
    data = E.secbytes(o2, sec)[val:val + size]
    inner = [r for r in E.relocs(o2, sec) if val <= r[0] < val + size]
    if not inner:
        assert E.rd(t_va, size) == data, (name, data)
        return "%d-byte string constant %r equal (candidate %s)" % (size, data.decode(), name)
    (r,) = inner
    assert size == 24 and r[0] == val
    o3, v3, _, s3 = defsym(r[2])
    n = int.from_bytes(data[8:16], "little")
    cstr = E.secbytes(o3, s3)[v3 + r[3]:v3 + r[3] + n]
    tb = E.rd(t_va, 24)
    rel = TS.DYN[t_va]
    assert rel[0] == "RELATIVE"
    tstr = E.rd(rel[1], int.from_bytes(tb[8:16], "little"))
    rel_c = re.sub(rb"^.*/serde_json-1\.0\.154/", b"serde_json/", cstr)
    rel_t = re.sub(rb"^.*/z_vendor/serde_json/", b"serde_json/", tstr)
    assert data[16:24] == tb[16:24] and rel_c == rel_t, (cstr, tstr)
    line, col = int.from_bytes(tb[16:20], "little"), int.from_bytes(tb[20:24], "little")
    return "Location line %d column %d equal; file %s in #115, %s in the candidate (same crate-relative path %s)" % (
        line, col, tstr.decode(), cstr.decode(), rel_t.decode())


def main():
    if hashlib.sha256(E.BLOB).hexdigest() != E.SHA:
        raise SystemExit("wrong ELF")
    E.segs()
    print("ELF", E.SHA)
    print("rustc", E.sh("rustc", "+1.95.0", "--version").strip())
    print("main.rs sha256", hashlib.sha256((HERE / "candidate/src/main.rs").read_bytes()).hexdigest())
    TS.DYN = TS.dynrel()
    TS.REG = TS.registry()
    TS.location = location
    sys.path.insert(0, str(ROOT / "tools"))
    import fde_extents
    TS.FDES = {x["start"]: x["end"] for x in fde_extents.fde_extents(E.BLOB)[1]}
    frames_t = E.sh("readelf", "--debug-dump=frames-interp", str(E.ELF))
    records, bodies = [], bytearray()
    with tempfile.TemporaryDirectory() as td:
        syms = build(td)
        ent = sorted((s, v[1]) for s, v in syms.items() if "Unvalidated$LT$T$GT$$GT$9serialize" in s)
        print("candidate Unvalidated<T>::serialize instances:", len(ent), "sizes", [n for _, n in ent])
        for lo, hi in TARGETS:
            t = E.rd(lo, hi - lo)
            hits = [s for s, n in ent if n == len(t) and not TS.masked(syms[s][0], s, t)[2]]
            print("instances equal to %#x outside relocations: %d" % (lo, len(hits)))
            (sym,) = hits
            TS.prove(syms, sym, lo, hi, frames_t, records, bodies)
    starts = set(lo for lo, _ in TARGETS)
    for va in (0x50ac7d0, 0x50b0260, 0x467afe0):
        w = TS.REG.get(va)
        b = E.rd(va, TS.FDES[va] - va)
        dst = lambda i: va + i + 5 + int.from_bytes(b[i + 1:i + 5], "little", signed=True)
        hits = [i for i in range(len(b) - 4) if b[i] == 0xe8 and dst(i) in starts]
        print("RE-010 window %s (%s): rel32 calls at %s reach %s" % (w and w["id"], w and w["label"][:60], [hex(i) for i in hits], [hex(dst(i)) for i in hits]))
    if "--write" in sys.argv:
        (HERE / "bodies.bin").write_bytes(bodies)
        (HERE / "records.json").write_text(json.dumps(dict(target_sha256=E.SHA, records=records), indent=1) + "\n", encoding="utf-8")
    tot = sum(r["bytes"] for r in records)
    print("TOTAL %d functions, %d bytes, all equal outside relocations" % (len(records), tot))


if __name__ == "__main__":
    main()
