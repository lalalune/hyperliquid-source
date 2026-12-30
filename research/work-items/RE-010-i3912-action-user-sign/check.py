"""Compare the harness build of the action-wire user-signed dispatch (sg_harness::sign) with node #115 0x36c5350..0x36c5676.

Static only: the pinned ELF is read as data; the candidate is built offline with cargo +1.95.0 (ThinLTO, 16 codegen units)
from harness/. Checks: equal length, every byte outside the relocation fields equal, the 92-entry jump table equal as
function-relative arm offsets, every GOT hook call in the arm of the Action variant it serves, the default call to the
L1 signer 0x36aaf10, CFI rows equal and no LSDA. Usage: python3 check.py [--write]
"""
import glob, hashlib, json, os, re, struct, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT)
ELF = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TRIPLE = "x86_64-unknown-linux-gnu"
FIXED = Path("/tmp/node115-i3912-action-user-sign")
PAT, S, E = "sg_harness4sign", 0x36c5350, 0x36c5676
TABLE, ARMS, DEFAULT = 0x79b290, 92, 0x36aaf10
RTYPE = {"R_X86_64_PC32": 2, "R_X86_64_PLT32": 4, "R_X86_64_GOTPCREL": 9, "R_X86_64_GOTPCRELX": 41, "R_X86_64_REX_GOTPCRELX": 42}
Q = chr(39)


def sh(*a, **k):
    return subprocess.check_output(list(a), text=True, **k)


def segs(elf):
    out = []
    for l in sh("readelf", "-lW", str(elf)).splitlines():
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


def got_slots(elf):
    """GOT slot -> function address, from the R_X86_64_RELATIVE dynamic relocations of the pinned ELF."""
    out = {}
    for l in sh("readelf", "-rW", str(elf)).splitlines():
        p = l.split()
        if len(p) >= 4 and p[2] == "R_X86_64_RELATIVE":
            out[int(p[0], 16)] = int(p[3], 16)
    return out


def table(blob, sg, start, lea_off, body):
    """Arm offsets (relative to the function start) of the jump table addressed by the lea at lea_off."""
    t = start + lea_off + 7 + struct.unpack("<i", body[lea_off + 3:lea_off + 7])[0]
    return t, [t + struct.unpack("<i", read(blob, sg, t + 4 * i, 4))[0] - start for i in range(ARMS)]


def build(tmp):
    if FIXED.is_symlink():
        FIXED.unlink()
    FIXED.symlink_to(ROOT)
    try:
        env = dict(os.environ, RUSTFLAGS="-C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all",
                   CARGO_TARGET_DIR=str(Path(tmp) / "t"), CARGO_INCREMENTAL="0")
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--target", TRIPLE,
                        "--manifest-path", str(FIXED / REL / "harness/Cargo.toml")], check=True, env=env)
    finally:
        FIXED.unlink()
    rel = Path(tmp) / "t" / TRIPLE / "release"
    objs = [o for o in sorted(glob.glob(str(rel / "deps/sg_harness-*.o"))) if Path(o).read_bytes()[:4] == b"\x7fELF"]
    return objs, rel / "sg-harness"


def main():
    blob = ELF.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == SHA
    print(SHA, sh("rustc", "+1.95.0", "--version").strip())
    sg = segs(ELF)
    got = got_slots(ELF)
    with tempfile.TemporaryDirectory() as tmp:
        objs, binary = build(tmp)
        print("objects:", len(objs))
        hits = sorted({(o, int(r[1], 16), r[3]) for o in objs for r in (l.split() for l in sh("nm", "-S", "--defined-only", o).splitlines())
                       if len(r) == 4 and PAT in r[3]})
        print("candidate instances (size):", [h[1] for h in hits])
        assert len(hits) == 1 and hits[0][1] == E - S, hits
        obj, size, sym = hits[0]
        t = read(blob, sg, S, E - S)
        c = section(obj, ".text." + sym, tmp)
        rel = relocs(obj, ".text." + sym)
        mask = {i for r in rel for i in range(r[0], r[0] + 4)}
        raw = [i for i in range(len(t)) if t[i] != c[i]]
        bad = [i for i in raw if i not in mask]
        print("text bytes %d/%d raw-equal; outside %d relocation fields %d/%d equal" % (len(t) - len(raw), len(t), len(rel), len(t) - len(mask) - len(bad), len(t) - len(mask)))
        assert len(c) == len(t) and not bad
        lea = [r for r in rel if r[1] == "R_X86_64_PC32"]
        assert len(lea) == 1 and t[lea[0][0] - 3:lea[0][0]] == bytes.fromhex("488d05"), lea
        tt, tarms = table(blob, sg, S, lea[0][0] - 3, t)
        bsg, bblob = segs(binary), binary.read_bytes()
        bstart = int([l.split()[0] for l in sh("nm", str(binary)).splitlines() if PAT in l][0], 16)
        cb = read(bblob, bsg, bstart, E - S)
        ct, carms = table(bblob, bsg, bstart, lea[0][0] - 3, cb)
        print("jump table target %#x candidate %#x: %d arms, equal as function-relative offsets: %s" % (tt, ct, ARMS, tarms == carms))
        assert tt == TABLE and tarms == carms
        starts = sorted(set(tarms))
        dests = [dict(offset=lea[0][0], type="R_X86_64_PC32", target="%#x" % tt, referent="92-entry jump table over the Action variant index")]
        hooks = 0
        for off, ty, name, add in rel:
            disp = int.from_bytes(t[off:off + 4], "little", signed=True)
            dest = S + off + 4 + disp
            if ty == "R_X86_64_PC32":
                continue
            if ty == "R_X86_64_PLT32":
                assert "l1_sign" in name and dest == DEFAULT, (name, hex(dest))
                print("  %#05x PLT32 -> %#x  default L1 signer (%s)" % (off, dest, name[:60]))
                dests.append(dict(offset=off, type=ty, target="%#x" % dest, referent="L1 action signer 0x36aaf10"))
                continue
            assert ty in RTYPE and "GOTPCREL" in ty and t[off - 2:off] == bytes.fromhex("ff15"), (ty, name)
            arm = max(a for a in starts if a <= off)
            idx = [i for i, a in enumerate(tarms) if a == arm]
            m = re.search(r"user_sign_(\d+)", name)
            assert m and idx == [int(m.group(1))], (name, idx)
            fn = got[dest]
            print("  %#05x %s slot %#x -> %#x  variant index %d (%s)" % (off, ty[9:], dest, fn, idx[0], name[:40]))
            dests.append(dict(offset=off, type=ty, target="%#x" % dest, slot_function="%#x" % fn, variant_index=idx[0]))
            hooks += 1
        print("hook calls:", hooks, "default arms:", sum(1 for a in tarms if a == tarms[0]))
        assert hooks == 21
        frames = sh("readelf", "--debug-dump=frames-interp", str(ELF))
        crow = fde_rows(sh("readelf", "--debug-dump=frames-interp", obj), "pc=0+[.][.]0+%x(?![0-9a-f])" % (E - S))
        trow = fde_rows(frames, "pc=0*%x[.][.]0*%x(?![0-9a-f])" % (S, E))
        norm = lambda rows: ["%x %s" % (int(r.split()[0], 16) - int(rows[0].split()[0], 16), " ".join(r.split()[1:])) for r in rows]
        print("CFI rows target %d candidate %d; equal after rebasing pc: %s" % (len(trow), len(crow), norm(trow) == norm(crow)))
        assert norm(trow) == norm(crow)
        lsda = (".gcc_except_table." + sym) in sh("objdump", "-h", obj)
        print("candidate LSDA section present:", lsda)
        assert not lsda
        rec = dict(start=S, end=E, va="%#x" % S, symbol=sym, source_offset=0,
                   source_body_sha256=hashlib.sha256(c).hexdigest(), target_body_sha256=hashlib.sha256(t).hexdigest(),
                   relocations=[dict(offset=o_, width=4, type=RTYPE[ty], addend=a_) for o_, ty, _, a_ in rel],
                   destinations=dests, bytes=len(t), raw_equal_bytes=len(t) - len(raw), relocation_bytes=len(mask),
                   non_relocation_bytes=len(t) - len(mask), equal_non_relocation_bytes=len(t) - len(mask),
                   raw_equal=not raw, relocation_qualified=True, raw_difference_offsets=raw,
                   non_relocation_difference_offsets=[])
    if "--write" in sys.argv:
        (HERE / "bodies.bin").write_bytes(c)
        (HERE / "records.json").write_text(json.dumps(dict(target=str(ELF.relative_to(ROOT)), sha256=SHA, source="bodies.bin", records=[rec]), indent=1) + chr(10), encoding="utf-8")
    print(chr(10) + "OK: 0x36c5350 equal outside relocation fields")


main()
