"""Match the .data.rel.ro sections of the published Rust 1.95.0 libstd, libcore and liballoc rlibs, and of the crates
precompiled into the std distribution (addr2line, gimli, hashbrown, memchr, miniz_oxide, object, rustc-demangle,
std_detect), to node #115.

Static analysis only: the captured binary is read as data and never run.

  sysdata.py --extract LIBDIR   read the eleven rlibs in LIBDIR, write sections.json and sections.bin
  sysdata.py --write            match the committed sections against #115, write records.json, the shard and offline.log
  sysdata.py                    the same, checking that the committed outputs reproduce

A #115 object matches a rlib section when it has the same length, its dynamic relocations sit exactly at the
section relocation offsets (all R_X86_64_RELATIVE), every other byte is equal, and every pointer is accepted:
  sym      the addend is the start of a registered window whose label names the relocation symbol
  body     the addend holds the rlib function body outside its relocation fields, with at least 32 unmasked bytes
  bytes    for a pointer into rlib .rodata or .data, the #115 bytes at the addend equal the rlib bytes (at least 16)
A #115 address matched by two rlib sections that name different symbols is rejected as ambiguous.
"""
import argparse, bisect, functools, glob, hashlib, io, json, os, re, struct, subprocess, sys, tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = "research/data-windows/dep-sysroot-data-sections.json"
LIBS = (("std", "rust-std"), ("core", "rust-core"), ("alloc", "rust-alloc"),
        ("addr2line", "rust-std"), ("gimli", "rust-std"), ("hashbrown", "rust-std"), ("memchr", "rust-std"),
        ("miniz_oxide", "rust-std"), ("object", "rust-std"), ("rustc_demangle", "rust-std"), ("std_detect", "rust-std"))
NL = chr(10)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def text_name(r):
    ts = r.get("tsec", "")
    return r["sym"] or ts.replace(".text.unlikely.", "", 1).replace(".text.", "", 1)


def is_data(r):
    ts = r.get("tsec", "")
    return ts.startswith(".rodata") or ts.startswith(".data")


def extract(libdir):
    out, blob, rlibs = [], b"", dict()
    objs = []
    with tempfile.TemporaryDirectory() as tmp:
        for lib, _ in LIBS:
            [path] = sorted(Path(libdir).glob("lib%s-*.rlib" % lib))
            rlibs[path.name] = digest(path.read_bytes())
            d = Path(tmp) / lib
            d.mkdir()
            subprocess.run(["ar", "x", str(path)], cwd=d, check=True)
            for o in sorted(d.glob("*.o")):
                objs.append((lib, ELFFile(io.BytesIO(o.read_bytes()))))
    for lib, e in objs:
        st = e.get_section_by_name(".symtab")
        for rs in e.iter_sections():
            if rs["sh_type"] != "SHT_RELA":
                continue
            t = e.get_section(rs["sh_info"])
            if not t.name.startswith(".data.rel.ro"):
                continue
            rel = []
            for r in rs.iter_relocations():
                sy = st.get_symbol(r["r_info_sym"])
                d = dict(off=r["r_offset"], type=r["r_info_type"], addend=r["r_addend"], sym=sy.name)
                if sy["st_shndx"] != "SHN_UNDEF":
                    s2 = e.get_section(sy["st_shndx"])
                    d["tsec"] = s2.name
                    v = sy["st_value"] + r["r_addend"]
                    d["tbytes"] = s2.data()[v:v + 256].hex() if s2["sh_type"] != "SHT_NOBITS" else ""
                rel.append(d)
            data = t.data()
            out.append(dict(lib=lib, name=t.name, offset=len(blob), size=len(data), relocs=sorted(rel, key=lambda x: x["off"])))
            blob += data
    want = {text_name(r) for s in out for r in s["relocs"] if not is_data(r)}
    bodies = dict()
    for lib, e in objs:
        for sy in e.get_section_by_name(".symtab").iter_symbols():
            if sy.name in want and sy["st_info"]["type"] == "STT_FUNC" and sy["st_shndx"] != "SHN_UNDEF" and sy["st_value"] == 0:
                sec = e.get_section(sy["st_shndx"])
                rs = e.get_section_by_name(".rela" + sec.name)
                mask = sorted(r["r_offset"] for r in (rs.iter_relocations() if rs else []))
                bodies[sy.name] = dict(lib=lib, body=sec.data()[:sy["st_size"]].hex(), mask=mask)
    (HERE / "sections.bin").write_bytes(blob)
    (HERE / "sections.json").write_text(json.dumps(dict(rlibs=rlibs, sections_sha256=digest(blob), sections=out,
                                                        bodies=bodies), indent=0, sort_keys=True) + NL)
    print("sections", len(out), "bodies", len(bodies), "rlibs", json.dumps(rlibs, sort_keys=True))


class Node:
    def __init__(self):
        self.data = NODE.read_bytes()
        if digest(self.data) != SHA:
            raise ValueError("target digest")
        self.elf = ELFFile(io.BytesIO(self.data))
        self.secs = [s for s in self.elf.iter_sections() if s["sh_addr"]]
        self.dyn = {r["r_offset"]: (r["r_info_type"], r["r_addend"])
                    for r in self.elf.get_section_by_name(".rela.dyn").iter_relocations()}

    def read(self, va, n):
        for s in self.secs:
            if s["sh_addr"] <= va < s["sh_addr"] + s["sh_size"] and s["sh_type"] != "SHT_NOBITS":
                o = s["sh_offset"] + va - s["sh_addr"]
                return self.data[o:o + n]
        return b""

    def section(self, name):
        s = self.elf.get_section_by_name(name)
        return s["sh_addr"], s["sh_addr"] + s["sh_size"]


def WITHDRAWN(shard):
    """vaults-relro shards: their owner (vaults-lead) is withdrawing every row that doubles a library window."""
    return "vaults-relro" in shard


def registry():
    reg = json.loads((ROOT / "research/byte-windows.json").read_bytes())
    ws = list(reg["windows"])
    for s in reg["shards"]:
        ws += json.loads((ROOT / s).read_bytes())["windows"]
    ws = sorted((w for w in ws if w.get("target") == "node115"), key=lambda w: w["start"])
    dreg = json.loads((ROOT / "research/data-windows.json").read_bytes())
    ds = list(dreg.get("data_windows", []))
    for s in dreg["shards"]:
        if s != SHARD and not WITHDRAWN(s):
            x = json.loads((ROOT / s).read_bytes())
            ds += x.get("data_windows", x.get("windows", []))
    ds = sorted((d["address"], d["address"] + d["size"], d["id"]) for d in ds if d.get("target") == "node115")
    return ws, ds


def lea_xrefs(code, base, lo, hi):
    out = {}
    for m in re.finditer(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", code):
        p = m.start()
        dest = base + p + 7 + struct.unpack_from("<i", code, p + 3)[0]
        if lo <= dest < hi:
            out.setdefault(dest, []).append(base + p)
    return out


def labels(ws):
    lab, pre = dict(), dict()
    for w in ws:
        for t in re.findall(r"_(?:ZN|R)[0-9A-Za-z_\$\.]+", w.get("label", "")):
            lab.setdefault(t, set()).add(w["start"])
    for t in lab:
        if len(t) >= 60:
            pre.setdefault(t[:60], []).append(t)

    @functools.lru_cache(None)
    def addrs(sym):
        base = sym.split(".llvm.")[0]
        if sym in lab or base in lab:
            return frozenset(lab.get(sym, set()) | lab.get(base, set()))
        out = set()
        for t in pre.get(base[:60], ()):
            if t.startswith(base) or base.startswith(t):
                out.update(lab[t])
        return frozenset(out)
    return addrs


def compute():
    doc = json.loads((HERE / "sections.json").read_text())
    blob = (HERE / "sections.bin").read_bytes()
    assert digest(blob) == doc["sections_sha256"], "sections.bin digest"
    node = Node()
    lo, hi = node.section(".data.rel.ro")
    ws, ds = registry()
    addrs = labels(ws)
    starts, dstarts = [w["start"] for w in ws], [d[0] for d in ds]
    rel = node.read(lo, hi - lo)
    dyn = node.dyn
    words = dict()
    for a in range(lo, hi - 8, 8):
        if a not in dyn:
            words.setdefault(rel[a - lo:a - lo + 8], []).append(a)
    slots = sorted(a for a, (t, _) in dyn.items() if t == 8 and lo <= a < hi)

    def accept(r, ad):
        if not is_data(r):
            if ad in addrs(text_name(r)):
                return "sym"
            bd = doc["bodies"].get(text_name(r))
            if bd:
                body, msk = bytes.fromhex(bd["body"]), set()
                for mo in bd["mask"]:
                    msk.update(range(mo, mo + 4))
                tg = node.read(ad, len(body))
                if len(body) - len(msk) >= 32 and tg == bytes(tg[i] if i in msk else body[i] for i in range(len(body))):
                    return "body %d B" % len(body)
            return None
        tb = bytes.fromhex(r.get("tbytes", ""))
        tg, m = node.read(ad, len(tb)), 0
        while m < len(tb) and m < len(tg) and tb[m] == tg[m]:
            m += 1
        return "bytes %d" % m if tb and (m == len(tb) or m >= 16) else None

    found = []
    for sec in doc["sections"]:
        data, n = blob[sec["offset"]:sec["offset"] + sec["size"]], sec["size"]
        offs = [r["off"] for r in sec["relocs"]]
        if any(r["type"] != 1 or r["off"] % 8 for r in sec["relocs"]):
            continue
        key = next((k for k in range(0, n - 7, 8) if k not in offs and data[k:k + 8] != bytes(8)), None)
        cands = [p - key for p in words.get(data[key:key + 8], [])] if key is not None else [s - offs[0] for s in slots] if offs else []
        for a in cands:
            if a < lo or a + n > hi or [o for o in range(0, n, 8) if a + o in dyn] != offs:
                continue
            if rel[a - lo:a - lo + n] != data:
                continue
            grounds = []
            for r in sec["relocs"]:
                t, ad = dyn[a + r["off"]]
                g = accept(r, ad) if t == 8 else None
                if g is None:
                    break
                grounds.append(dict(offset=r["off"], addend=hex(ad), symbol=text_name(r) if not is_data(r) else r.get("tsec"), basis=g))
            else:
                sig = digest(data + json.dumps([(r["off"], text_name(r), r.get("tbytes", "")[:64]) for r in sec["relocs"]], sort_keys=True).encode())
                found.append(dict(address=a, size=n, lib=sec["lib"], section=sec["name"], source_offset=sec["offset"],
                                  signature=sig, slots=grounds))
    return node, ws, ds, starts, dstarts, found


def render():
    node, ws, ds, starts, dstarts, found = compute()
    lo, hi = node.section(".data.rel.ro")
    ta, te = node.section(".text")
    xref = lea_xrefs(node.read(ta, te - ta), ta, lo, hi)

    def window_at(va):
        i = bisect.bisect_right(starts, va) - 1
        return ws[i] if i >= 0 and ws[i]["start"] <= va < ws[i]["end"] else None

    def covered(a, n):
        i = bisect.bisect_right(dstarts, a + n - 1) - 1
        return ds[i] if i >= 0 and ds[i][1] > a else None

    sigs = dict()
    for f in found:
        sigs.setdefault(f["address"], set()).add(f["signature"])
    log, new, same, allptr, ambiguous, seen = [], [], [], [], set(), set()
    for f in sorted(found, key=lambda f: (f["address"], f["source_offset"])):
        a = f["address"]
        if len(sigs[a]) > 1:
            if a not in ambiguous:
                log.append("ambiguous %#x %d B: %d rlib sections with different symbols" % (a, f["size"], len(sigs[a])))
            ambiguous.add(a)
            continue
        if a in seen:
            continue
        seen.add(a)
        c = covered(a, f["size"])
        users = [hex(s) for s in xref.get(a, [])]
        comps = sorted({w.get("component") for w in (window_at(int(u, 16)) for u in users) if w and w.get("component")})
        f = dict(f, address=hex(a), users=users, component=comps[0] if len(comps) == 1 else "foundation",
                 dependency=dict(LIBS)[f["lib"]], sha256=digest(node.read(a, f["size"])))
        del f["signature"]
        if c:
            f["registered_as"] = c[2]
            f["registered_extent_equal"] = c[0] == a and c[1] == a + f["size"]
            same.append(f)
            continue
        if 8 * len(f["slots"]) >= f["size"]:
            allptr.append(f)
            log.append("all-pointer %s %d B: no byte outside relocation fields, not registered" % (f["address"], f["size"]))
            continue
        new.append(f)
        log.append("match %s %d B %s %s slots %s" % (f["address"], f["size"], f["lib"], f["section"],
                   " ".join("%d=%s[%s]" % (s["offset"], s["addend"], s["basis"]) for s in f["slots"])))
    for f in same:
        log.append("already registered %s %d B as %s (same extent: %s)" % (f["address"], f["size"], f["registered_as"], f["registered_extent_equal"]))
    summary = dict(matched_addresses=len(sigs), ambiguous=len(ambiguous), already_registered=len(same),
                   already_registered_same_extent=sum(f["registered_extent_equal"] for f in same),
                   all_pointer_not_registered=len(allptr), new_windows=len(new), new_bytes=sum(f["size"] for f in new),
                   new_by_dependency={d: sum(f["dependency"] == d for f in new) for d in sorted({f["dependency"] for f in new})},
                   new_by_component={c: sum(f["component"] == c for f in new) for c in sorted({f["component"] for f in new})})
    log.append("summary " + json.dumps(summary, sort_keys=True))
    records = dict(target=dict(path="artifacts/node/115/hl-node", sha256=SHA), summary=summary, data=new, already_registered=same)
    windows = []
    for i, f in enumerate(new):
        windows.append(dict(
            id="node115-sysroot-data-" + f["address"][2:], target="node115", component=f["component"], dependency=f["dependency"],
            label="lib%s rlib data section %s (%d B, %d pointer slots)" % (f["lib"], f["section"], f["size"], len(f["slots"])),
            section=".data.rel.ro", address=int(f["address"], 16), size=f["size"], target_body_sha256=f["sha256"],
            source=dict(path=REL + "/sections.bin", encoding="binary", offset=f["source_offset"], length=f["size"], body_sha256=f["sha256"]),
            source_kind="published Rust 1.95.0 lib%s rlib .data.rel.ro section (RELA, pointer words zero); pointer addends read from #115 .rela.dyn" % f["lib"],
            boundary_basis="Complete rlib input section: length, relocation offsets and all bytes equal; every pointer accepted by symbol label, body or referenced bytes",
            evidence=REL + "/records.json",
            relocations=dict(path=REL + "/records.json", pointer=["data", i, "relocations"])))
        f["relocations"] = [dict(offset=s["offset"], kind=8, width=8, addend=int(s["addend"], 16)) for s in f["slots"]]
    return (json.dumps(records, indent=1, sort_keys=True) + NL,
            json.dumps(dict(schema_version=1, windows=[], data_windows=windows), indent=1, sort_keys=True) + NL, NL.join(log) + NL)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--extract", type=Path)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    if args.extract:
        return extract(args.extract)
    rec, shard, log = render()
    for path, text in ((HERE / "records.json", rec), (ROOT / SHARD, shard), (HERE / "offline.log", log)):
        if args.write:
            path.write_text(text)
        else:
            assert path.read_text() == text, "%s differs from a fresh run" % path.name
    print(log.splitlines()[-1])


if __name__ == "__main__":
    main()
