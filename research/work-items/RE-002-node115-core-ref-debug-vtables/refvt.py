"""Register node #115 dyn Debug vtables whose Self is a reference (core blanket impl of Debug for &T).

Static analysis only: the captured binary is read as data and never run.

  refvt.py --write   scan #115, write records.json, the shard and offline.log
  refvt.py           the same, checking that the committed outputs reproduce

A #115 32-byte object is accepted when its bytes equal the vtable rustc 1.95.0 emits in probe.o for
a reference to u64 as dyn Debug (null drop slot, size 8, align 8, one method pointer) with dynamic relocations only at
+24, the method addend starts a registered rust-core window whose label names the Debug-for-&T impl (and is not an
unmatched candidate, nor listed in RE-002-node115-data-objects/contradictions.tsv), the word at +32 is not a code pointer unless a registered data window starts there, and the
extent overlaps no registered data window.
"""
import argparse, bisect, hashlib, io, json, re, struct
from pathlib import Path
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = "research/data-windows/dep-core-ref-debug-vtables.json"
LT = chr(60)
KEYS = ("$RF$T$u20$as$u20$core..fmt..Debug", LT + "&T as core::fmt::Debug>::fmt", LT + "&T as fmt::Debug>::fmt",
        "Debug unsigned 64-bit reference")
NL = chr(10)
CONTRA = "research/work-items/RE-002-node115-data-objects/contradictions.tsv"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def probe():
    elf = ELFFile(open(HERE / "probe.o", "rb"))
    st = elf.get_section_by_name(".symtab")
    for rs in elf.iter_sections():
        if rs["sh_type"] != "SHT_RELA" or not rs.name.startswith(".rela.data.rel.ro..Lanon"):
            continue
        t = elf.get_section(rs["sh_info"])
        rel = list(rs.iter_relocations())
        sym = elf.get_section(st.get_symbol(rel[0]["r_info_sym"])["st_shndx"]).name
        assert t["sh_size"] == 32 and [r["r_offset"] for r in rel] == [24] and KEYS[0] in sym
        return t.data(), t["sh_offset"], sym
    raise AssertionError("no probe vtable")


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
    pbytes, poff, psym = probe()
    data = NODE.read_bytes()
    assert digest(data) == SHA, "target digest"
    elf = ELFFile(io.BytesIO(data))
    rr, tx = elf.get_section_by_name(".data.rel.ro"), elf.get_section_by_name(".text")
    ra, ro, rs = rr["sh_addr"], rr["sh_offset"], rr["sh_size"]
    xa, xs, xo = tx["sh_addr"], tx["sh_size"], tx["sh_offset"]
    dyn = {r["r_offset"]: (r["r_info_type"], r["r_addend"]) for r in elf.get_section_by_name(".rela.dyn").iter_relocations()}
    ws, ds = registry()
    wstart = {w["start"]: w for w in ws}
    starts, dstarts, dset = [w["start"] for w in ws], [d[0] for d in ds], {d[0] for d in ds}
    code = data[xo:xo + xs]
    refs = dict()
    for m in re.finditer(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", code):
        p = m.start()
        dest = xa + p + 7 + struct.unpack_from("<i", code, p + 3)[0]
        if ra <= dest < ra + rs:
            refs.setdefault(dest, []).append(xa + p)

    def covered(a, n):
        i = bisect.bisect_right(dstarts, a + n - 1) - 1
        return ds[i][2] if i >= 0 and ds[i][1] > a else None

    def window_at(va):
        i = bisect.bisect_right(starts, va) - 1
        return ws[i] if i >= 0 and ws[i]["start"] <= va < ws[i]["end"] else None

    flagged = {row.split(chr(9))[5] for row in (ROOT / CONTRA).read_text().splitlines()[1:] if row.count(chr(9)) >= 5}
    new, log, stat = [], [], dict(ambiguous_tail=0, already_registered=0, method_label_contradicted=0)
    for slot in sorted(dyn):
        t, ad = dyn[slot]
        a = slot - 24
        if t != 8 or not ra <= a <= ra + rs - 32 or not xa <= ad < xa + xs:
            continue
        if any(a + o in dyn for o in (0, 8, 16)) or data[ro + a - ra:ro + a - ra + 32] != pbytes:
            continue
        w = wstart.get(ad)
        if not w or w.get("dependency") != "rust-core" or "unmatched" in w.get("label", "").lower():
            continue
        if not any(k in w.get("label", "") for k in KEYS):
            continue
        if w["id"] in flagged:
            stat["method_label_contradicted"] += 1
            log.append("skipped %#x: method window %s is listed in %s" % (a, w["id"], CONTRA))
            continue
        nxt = dyn.get(a + 32)
        if nxt is not None and xa <= nxt[1] < xa + xs and a + 32 not in dset:
            stat["ambiguous_tail"] += 1
            log.append("ambiguous tail %#x: word +32 points at code %#x" % (a, nxt[1]))
            continue
        c = covered(a, 32)
        if c:
            stat["already_registered"] += 1
            log.append("already registered %#x as %s" % (a, c))
            continue
        users = [hex(u) for u in refs.get(a, [])]
        comps = sorted({x.get("component") for x in (window_at(int(u, 16)) for u in users) if x and x.get("component")})
        new.append(dict(address=hex(a), method=hex(ad), method_window=w["id"], users=users,
                        component=comps[0] if len(comps) == 1 else "foundation", sha256=digest(pbytes)))
        log.append("match %#x method %#x %s users %d" % (a, ad, w["id"], len(users)))
    summary = dict(stat, new_windows=len(new), new_bytes=32 * len(new),
                   new_by_component={c: sum(f["component"] == c for f in new) for c in sorted({f["component"] for f in new})})
    log.append("summary " + json.dumps(summary, sort_keys=True))
    windows = []
    for i, f in enumerate(new):
        windows.append(dict(
            id="node115-core-ref-debug-vtable-" + f["address"][2:], target="node115", component=f["component"], dependency="rust-core",
            label="core::fmt::Debug trait-object vtable for a reference type &T (Debug for &T blanket impl, T not identified; 32 B, method %s)" % f["method"],
            section=".data.rel.ro", address=int(f["address"], 16), size=32, target_body_sha256=f["sha256"],
            source=dict(path=REL + "/probe.o", encoding="binary", offset=poff, length=32, body_sha256=digest(pbytes)),
            source_kind="rustc 1.95.0 vtable of a reference to u64 as dyn Debug in probe.o; method addend read from #115 .rela.dyn",
            boundary_basis="Complete vtable: all bytes and the relocation offset equal the probe vtable; the method pointer starts a registered window naming the Debug-for-&T impl",
            evidence=REL + "/records.json",
            relocations=dict(path=REL + "/records.json", pointer=["data", i, "relocations"])))
        f["relocations"] = [dict(offset=24, kind=8, width=8, addend=int(f["method"], 16))]
    records = dict(target=dict(path="artifacts/node/115/hl-node", sha256=SHA),
                   probe=dict(path=REL + "/probe.o", sha256=digest((HERE / "probe.o").read_bytes()), method_symbol=psym),
                   summary=summary, data=new)
    return (json.dumps(records, indent=1, sort_keys=True) + NL,
            json.dumps(dict(schema_version=1, windows=[], data_windows=windows), indent=1, sort_keys=True) + NL, NL.join(log) + NL)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    rec, shard, log = render()
    for path, text in ((HERE / "records.json", rec), (ROOT / SHARD, shard), (HERE / "offline.log", log)):
        if args.write:
            path.write_text(text)
        else:
            assert path.read_text() == text, "%s differs from a fresh run" % path.name
    print(log.splitlines()[-1])


if __name__ == "__main__":
    main()
