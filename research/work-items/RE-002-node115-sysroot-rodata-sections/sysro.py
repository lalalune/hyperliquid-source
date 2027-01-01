"""Find the constant .rodata sections of the published Rust 1.95.0 libstd, libcore and liballoc rlibs in node #115.

Static analysis only: the captured binary is read as data and never run.

  sysro.py --extract LIBDIR   read the three rlibs, write rodata.json and rodata.bin
  sysro.py --write            search #115 .rodata, write records.json, the shard and offline.log
  sysro.py                    the same, checking that the committed outputs reproduce

Scope: rlib .rodata input sections without relocations and without SHF_MERGE (string pools are left out), at least
32 bytes long. A section is accepted when its bytes occur exactly once in #115 .rodata, at an address that respects
the section alignment, and the extent overlaps no registered data window.
"""
import argparse, bisect, hashlib, io, json, subprocess, tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = "research/data-windows/dep-sysroot-rodata-sections.json"
LIBS = (("std", "rust-std"), ("core", "rust-core"), ("alloc", "rust-alloc"))
MIN = 32
NL = chr(10)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def extract(libdir):
    out, blob, rlibs = [], b"", dict()
    with tempfile.TemporaryDirectory() as tmp:
        for lib, _ in LIBS:
            [path] = sorted(Path(libdir).glob("lib%s-*.rlib" % lib))
            rlibs[path.name] = digest(path.read_bytes())
            d = Path(tmp) / lib
            d.mkdir()
            subprocess.run(["ar", "x", str(path)], cwd=d, check=True)
            for o in sorted(d.glob("*.o")):
                el = ELFFile(io.BytesIO(o.read_bytes()))
                relocd = {el.get_section(s["sh_info"]).name for s in el.iter_sections() if s["sh_type"] == "SHT_RELA"}
                for s in el.iter_sections():
                    if (not s.name.startswith(".rodata") or s["sh_flags"] & 0x10 or s.name in relocd
                            or s["sh_type"] == "SHT_NOBITS" or s["sh_size"] < MIN):
                        continue
                    data = s.data()
                    out.append(dict(lib=lib, name=s.name, offset=len(blob), size=len(data), align=s["sh_addralign"]))
                    blob += data
    (HERE / "rodata.bin").write_bytes(blob)
    (HERE / "rodata.json").write_text(json.dumps(dict(rlibs=rlibs, rodata_sha256=digest(blob), min_size=MIN, sections=out),
                                                 indent=0, sort_keys=True) + NL)
    print("sections", len(out), "bytes", len(blob))


def registry():
    reg = json.loads((ROOT / "research/byte-windows.json").read_bytes())
    ws = list(reg["windows"])
    for s in reg["shards"]:
        ws += json.loads((ROOT / s).read_bytes())["windows"]
    ws = sorted((w for w in ws if w.get("target") == "node115"), key=lambda w: w["start"])
    dreg = json.loads((ROOT / "research/data-windows.json").read_bytes())
    ds = list(dreg.get("data_windows", []))
    for s in dreg["shards"]:
        if s != SHARD:
            x = json.loads((ROOT / s).read_bytes())
            ds += x.get("data_windows", x.get("windows", []))
    ds = sorted((d["address"], d["address"] + d["size"], d["id"]) for d in ds if d.get("target") == "node115")
    return ws, ds


def render():
    import re, struct
    doc = json.loads((HERE / "rodata.json").read_text())
    blob = (HERE / "rodata.bin").read_bytes()
    assert digest(blob) == doc["rodata_sha256"], "rodata.bin digest"
    data = NODE.read_bytes()
    assert digest(data) == SHA, "target digest"
    elf = ELFFile(io.BytesIO(data))
    q, t = elf.get_section_by_name(".rodata"), elf.get_section_by_name(".text")
    qa, ro = q["sh_addr"], data[q["sh_offset"]:q["sh_offset"] + q["sh_size"]]
    code = data[t["sh_offset"]:t["sh_offset"] + t["sh_size"]]
    ws, ds = registry()
    starts, dstarts = [w["start"] for w in ws], [d[0] for d in ds]
    refs = dict()
    for m in re.finditer(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", code):
        p = m.start()
        dest = t["sh_addr"] + p + 7 + struct.unpack_from("<i", code, p + 3)[0]
        if qa <= dest < qa + len(ro):
            refs.setdefault(dest, []).append(t["sh_addr"] + p)

    def covered(a, n):
        i = bisect.bisect_right(dstarts, a + n - 1) - 1
        return ds[i][2] if i >= 0 and ds[i][1] > a else None

    def window_at(va):
        i = bisect.bisect_right(starts, va) - 1
        return ws[i] if i >= 0 and ws[i]["start"] <= va < ws[i]["end"] else None

    log, new, same, seen = [], [], [], set()
    stat = dict(none=0, multiple=0, misaligned=0, duplicate_section=0)
    for s in doc["sections"]:
        body = blob[s["offset"]:s["offset"] + s["size"]]
        hits, p = [], ro.find(body)
        while p >= 0 and len(hits) < 3:
            hits.append(qa + p)
            p = ro.find(body, p + 1)
        if not hits:
            stat["none"] += 1
            continue
        if len(hits) > 1:
            stat["multiple"] += 1
            log.append("multiple %s %s %d B at %s" % (s["lib"], s["name"], s["size"], " ".join(hex(h) for h in hits)))
            continue
        a = hits[0]
        if a % max(s["align"], 1):
            stat["misaligned"] += 1
            continue
        if a in seen:
            stat["duplicate_section"] += 1
            continue
        seen.add(a)
        c = covered(a, s["size"])
        if c:
            same.append(dict(address=hex(a), size=s["size"], lib=s["lib"], section=s["name"], registered_as=c))
            continue
        users = [hex(u) for u in refs.get(a, [])]
        comps = sorted({w.get("component") for w in (window_at(int(u, 16)) for u in users) if w and w.get("component")})
        new.append(dict(address=hex(a), size=s["size"], lib=s["lib"], section=s["name"], source_offset=s["offset"],
                        dependency=dict(LIBS)[s["lib"]], users=users,
                        component=comps[0] if len(comps) == 1 else "foundation", sha256=digest(body)))
        log.append("match %s %d B %s %s users %d" % (hex(a), s["size"], s["lib"], s["name"], len(users)))
    for f in same:
        log.append("already registered %s %d B %s as %s" % (f["address"], f["size"], f["section"], f["registered_as"]))
    summary = dict(stat, sections=len(doc["sections"]), already_registered=len(same), new_windows=len(new),
                   new_bytes=sum(f["size"] for f in new),
                   new_by_dependency={d: sum(f["dependency"] == d for f in new) for d in sorted({f["dependency"] for f in new})})
    log.append("summary " + json.dumps(summary, sort_keys=True))
    windows = [dict(
        id="node115-sysroot-rodata-" + f["address"][2:], target="node115", component=f["component"], dependency=f["dependency"],
        label="lib%s rlib constant section %s (%d B)" % (f["lib"], f["section"], f["size"]),
        section=".rodata", address=int(f["address"], 16), size=f["size"], target_body_sha256=f["sha256"],
        source=dict(path=REL + "/rodata.bin", encoding="binary", offset=f["source_offset"], length=f["size"], body_sha256=f["sha256"]),
        source_kind="published Rust 1.95.0 lib%s rlib .rodata input section without relocations" % f["lib"],
        boundary_basis="Complete rlib input section, found exactly once in #115 .rodata at its alignment",
        evidence=REL + "/records.json") for f in new]
    records = dict(target=dict(path="artifacts/node/115/hl-node", sha256=SHA), summary=summary, data=new, already_registered=same)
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
