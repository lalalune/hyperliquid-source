"""Compare the rayon 1.10.0 bridge_producer_consumer::helper instance with node #115 0x3ebdd10..0x3ebdf64.

Static only: the pinned ELF is read as data; the candidate is built offline with cargo +1.95.0 (ThinLTO).
"""
import glob, hashlib, os, re, shutil, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ELF = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGETS = [("bridge_producer_consumer6helper", 0x3ebdd10, 0x3ebdf64), ("CollectReducer", 0x3657d50, 0x3657e80), ("drop_in_place$LT$rayon..iter..collect..consumer..CollectResult", 0x36d1860, 0x36d18e0), ("collect..consumer..CollectResult$LT$T$GT$$u20$as$u20$core..ops..drop..Drop", 0x37bd9c0, 0x37bda40), ("UnsafeCell$LT$rayon_core..job..JobResult$LT$rayon..iter..collect", 0x36d45c0, 0x36d46d1), ("StackJob$LT$rayon_core..latch..SpinLatch$C$rayon_core..join..join_context..call_b", 0x3d14070, 0x3d14181), ("StackJob$LT$rayon_core..latch..SpinLatch$C$rayon_core..registry..Registry..in_worke", 0x3cff390, 0x3cff557), ("StackJob$LT$rayon_core..latch..LatchRef$LT$rayon_core..latch..LockLatch", 0x3f30f00, 0x3f310d7)]
# Second build of the same source with codegen-units = 1 and the global allocator in its own crate
# (rayon-cgu1/): #115 calls the drop glue of CollectResult (0x36d1860) from this landing pad, which the
# 16-CGU build inlines. Neither build alone reproduces every target.
TARGETS_CGU1 = [("342drop_in_place$LT$rayon_core..job..JobResult$LT$$LP$rayon..iter..collect", 0x36da520, 0x36da6e7)]
SHAPE = ROOT / "research/work-items/RE-005-node115-recovery-collector-shape"
EXPECT = {0x3ebdd10: {0x8f: ("Folder12consume_iter", 0x3713300)}}
Q = chr(39)
RECORDS, BODIES = [], bytearray()
RTYPE = {"R_X86_64_PC32": 2, "R_X86_64_PLT32": 4, "R_X86_64_GOTPCREL": 9}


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


def relocs(obj, sec):
    rel, cur = [], None
    text = sh("readelf", "-rW", obj)
    heads = [l.split(Q)[1] for l in text.splitlines() if l.startswith("Relocation section")]
    want = ".rela" + sec
    hit = [h for h in heads if h == want] or [h for h in heads if len(h) >= 200 and want.startswith(h)]
    assert len(hit) <= 1, (sec, hit)
    for l in text.splitlines():
        if l.startswith("Relocation section"):
            cur = l.split(Q)[1]
        elif hit and cur == hit[0] and re.match(r"^[0-9a-f]{16} ", l):
            p = l.split()
            rel.append((int(p[0], 16), p[2], p[4], int(p[-1], 16) if p[-2] == "+" else -int(p[-1], 16)))
    return rel


def secbytes(obj, sec, tmp):
    f = tmp / "s.bin"
    subprocess.run(["objcopy", "-O", "binary", "--only-section=" + sec, obj, str(f)], check=True)
    return f.read_bytes()


def fde_rows(text, pat):
    lines = text.splitlines()
    for i, l in enumerate(lines):
        if "FDE" in l and re.search(pat, l):
            rows = []
            for r in lines[i + 2:]:
                if not r.strip():
                    break
                rows.append(r.strip())
            return rows
    raise SystemExit("FDE not found: " + pat)


def main():
    blob = ELF.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == SHA
    print(SHA, sh("rustc", "+1.95.0", "--version").strip())
    sg = segs()
    global RELATIVE, FRAMES
    global FRAMESI
    FRAMESI = sh("readelf", "--debug-dump=frames-interp", str(ELF))
    FRAMES = sh("readelf", "--debug-dump=frames", str(ELF))
    RELATIVE = [l for l in sh("readelf", "-rW", str(ELF)).splitlines() if "R_X86_64_RELATIVE" in l]
    g = dict(__file__=str(SHAPE / "variants.py"), __name__="variants")
    exec(compile((SHAPE / "variants.py").read_text(encoding="utf-8").replace("\nmain()\n", "\n"), "variants.py", "exec"), g)
    with tempfile.TemporaryDirectory() as top:
        for variant, targets in (("rayon", TARGETS), ("rayon-cgu1", TARGETS_CGU1)):
            d = Path(top) / variant
            d.mkdir()
            print(chr(10) + "=== candidate %s/" % variant)
            build(d, g, blob, sg, variant, targets)
    if "--write" in sys.argv:
        (HERE / "bodies.bin").write_bytes(bytes(BODIES))
        import json
        (HERE / "records.json").write_text(json.dumps(dict(target=str(ELF.relative_to(ROOT)), sha256=SHA, source="bodies.bin", records=RECORDS), indent=1) + chr(10), encoding="utf-8")


def build(d, g, blob, sg, variant, targets):
    shutil.copytree(HERE / variant, d / "p")
    (d / "p/src/tags.rs").write_text(g["tags"](), encoding="utf-8")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q"], cwd=d / "p", check=True,
                   env=dict(os.environ, CARGO_TARGET_DIR=str(d / "t"), RUSTFLAGS="--cap-lints=allow"))
    (d / "o").mkdir()
    subprocess.run(["ar", "x", str(d / "t/release/libnode115_collector_rayon.a")], cwd=d / "o", check=True)
    syms = {}
    for o in sorted(glob.glob(str(d / "o/*.o"))):
        for l in sh("objdump", "-t", o).splitlines():
            m = re.match(r"^([0-9a-f]{16}) .{7} (\S+)\s+([0-9a-f]{16})\s+(?:\.hidden\s+)?(\S+)", l)
            if m and m.group(2) != "*UND*":
                syms[m.group(4)] = (o, m.group(2), int(m.group(1), 16), int(m.group(3), 16))
    for pat, s_, e_ in targets:
        compare(d, blob, sg, syms, pat, s_, e_)


def lsda_compare(obj, sym, S, d):
    sys.path.insert(0, str(ROOT / "tools"))
    import foundation_lsda_call_site as L
    data = ELF.read_bytes()
    secs = {x["name"]: x for x in L.parse_sections(data)}
    eh, gx = secs[".eh_frame"], secs[".gcc_except_table"]
    _, fdes = L.walk_eh_frame(data[eh["offset"]:eh["offset"] + eh["size"]], eh["va"])
    (fde,) = [f for f in fdes if f["entry"] == S]
    names = sh("objdump", "-h", obj)
    has = (".gcc_except_table." + sym) in names
    if fde["lsda"] is None or fde["lsda"]["value"] is None:
        print("LSDA: target none; candidate section present:", has)
        assert not has
        return
    t = L.decode_lsda(data[gx["offset"]:gx["offset"] + gx["size"]], fde["lsda"]["value"], gx["va"])
    c = L.decode_lsda(secbytes(obj, ".gcc_except_table." + sym, d), 0, 0)
    same = t["header"]["header_bytes_hex"] == c["header"]["header_bytes_hex"] and t["call_site_table_bytes_hex"] == c["call_site_table_bytes_hex"]
    print("LSDA at %#x: %d call sites, header and call-site table bytes equal: %s; actions %s" % (fde["lsda"]["value"], len(t["call_sites"]), same, sorted({x["action"] for x in t["call_sites"]})))
    assert same and t["call_sites"] == c["call_sites"]
    cb = secbytes(obj, ".gcc_except_table." + sym, d)
    off = fde["lsda"]["value"] - gx["va"] + gx["offset"]
    tb = data[off:off + len(cb)]
    print("  ttype encoding %#x; whole LSDA %d bytes raw-equal: %s (%s)" % (t["header"]["ttype_encoding"], len(cb), tb == cb, cb.hex()))
    assert tb == cb and not relocs(obj, ".gcc_except_table." + sym)


def compare(d, blob, sg, syms, PAT, S, E):
    print(chr(10) + "== %#x..%#x %s" % (S, E, PAT))
    t = read(blob, sg, S, E - S)
    hits = []
    for o in sorted(glob.glob(str(d / "o/*.o"))):
        for l in sh("nm", "-S", "--defined-only", o).splitlines():
            r = l.split()
            if len(r) == 4 and PAT in r[3]:
                hits.append((o, int(r[1], 16), r[3]))
    print(PAT, "instances", sorted(h[1] for h in hits))
    obj, size, sym = [h for h in hits if h[1] == E - S][0]
    sec = ".text." + sym
    c = secbytes(obj, sec, d)
    rel = relocs(obj, sec)
    mask = {i for r in rel for i in range(r[0], r[0] + 4)}
    eq = sum(1 for i in range(len(t)) if t[i] == c[i])
    bad = [i for i in range(len(t)) if t[i] != c[i] and i not in mask]
    print("text bytes %d/%d raw-equal; outside %d relocation fields %d/%d equal" % (eq, len(t), len(rel), len(t) - len(mask) - len(bad), len(t) - len(mask)))
    assert len(c) == len(t) and not bad
    raw = [i for i in range(len(t)) if t[i] != c[i]]
    RECORDS.append(dict(start=S, end=E, va="%#x" % S, symbol=sym, source_offset=len(BODIES),
                        source_body_sha256=hashlib.sha256(c).hexdigest(), target_body_sha256=hashlib.sha256(t).hexdigest(),
                        relocations=[dict(offset=o_, width=4, type=RTYPE[ty], addend=a_) for o_, ty, _, a_ in rel],
                        destinations=[], bytes=len(t), raw_equal_bytes=len(t) - len(raw), relocation_bytes=len(mask),
                        non_relocation_bytes=len(t) - len(mask), equal_non_relocation_bytes=len(t) - len(mask),
                        raw_equal=not raw, relocation_qualified=True, raw_difference_offsets=raw,
                        non_relocation_difference_offsets=[]))
    BODIES.extend(c)
    for off, ty, name, add in rel:
        tv = int.from_bytes(t[off:off + 4], "little", signed=True)
        dest = S + off + 4 + tv
        dm = sh("c++filt", input=name).strip()
        note = ""
        if off in EXPECT.get(S, {}):
            assert EXPECT[S][off][0] in name and dest == EXPECT[S][off][1], (hex(off), name, hex(dest))
            note = "expected"
        if ty == "R_X86_64_PC32" and name in syms:
            dobj, dsec, val, n = syms[name]
            whole = secbytes(dobj, dsec, d)
            n = n or len(whole) - val
            cd = whole[val:val + n]
            dmask = {i - val for r in relocs(dobj, dsec) for i in range(r[0], r[0] + 8) if val <= r[0] < val + n}
            tgt = dest - (add + 4)
            td = read(blob, sg, tgt, n)
            if dmask:
                assert n == 24 and dmask == set(range(8)), name
                r = [r for r in relocs(dobj, dsec) if r[0] == val][0]
                sobj, ssec, sval, _ = syms[r[2]] if r[2] in syms else (dobj, r[2], 0, 0)
                clen = int.from_bytes(cd[8:16], "little")
                cpath = secbytes(sobj, ssec, d)[sval + r[3]:sval + r[3] + clen].decode()
                tptr = [int(x.split()[-1], 16) for x in RELATIVE if int(x.split()[0], 16) == tgt][0]
                tpath = read(blob, sg, tptr, int.from_bytes(td[8:16], "little")).decode()
                ctail, ttail = cpath.split("rayon-1.10.0/", 1)[1], tpath.split("z_vendor/rayon/", 1)[1]
                assert cd[16:] == td[16:] and ctail == ttail, (name, cpath, tpath)
                note = "Location %s:%d:%d (target %s; path pointer and length masked)" % (ctail, int.from_bytes(td[16:20], "little"), int.from_bytes(td[20:24], "little"), tpath)
            else:
                assert cd == td, name
                note = "data %d bytes equal %s" % (n, bytes(cd))
            dest = tgt
        if ty in ("R_X86_64_PLT32", "R_X86_64_GOTPCREL"):
            fn = dest
            if ty == "R_X86_64_GOTPCREL":
                slot = [x for x in RELATIVE if int(x.split()[0], 16) == dest]
                fn = int(slot[0].split()[-1], 16) if slot else None
                note = "GOT slot -> %s" % (hex(fn) if fn else "no RELATIVE")
            m = re.search(r"pc=0*%x[.][.]0*([0-9a-f]+)" % fn, FRAMES) if fn else None
            tsz = int(m.group(1), 16) - fn if m else None
            csz = syms[name][3] if name in syms else None
            note += " target FDE %s bytes, candidate symbol %s bytes" % (tsz, csz)
            if csz and tsz and csz != tsz:
                note += " (size differs; callee not claimed)"
        RECORDS[-1]["destinations"].append(dict(offset=off, type=ty, target="%#x" % dest, symbol=dm[:120]))
        print("  %#05x %-17s -> %#x  %s  %s" % (off, ty, dest, dm[:90], note))
    crow = fde_rows(sh("readelf", "--debug-dump=frames-interp", obj), "pc=0+[.][.]0+%x" % (E - S))
    trow = fde_rows(FRAMESI, "pc=0*%x[.][.]0*%x" % (S, E))
    norm = lambda rows: ["%x %s" % (int(r.split()[0], 16) - int(rows[0].split()[0], 16), " ".join(r.split()[1:])) for r in rows]
    print("CFI rows target %d candidate %d; equal after rebasing pc: %s" % (len(trow), len(crow), norm(trow) == norm(crow)))
    assert norm(trow) == norm(crow)
    lsda_compare(obj, sym, S, d)
    for r in norm(trow):
        print("  ", r)

main()
