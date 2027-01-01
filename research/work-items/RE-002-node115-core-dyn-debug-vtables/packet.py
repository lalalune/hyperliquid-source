"""RE-002 #11390: core::fmt::Debug trait-object vtables for core leaf types in node #115.

python3 packet.py          recompute and compare with records.json, offline.log and the shard
python3 packet.py --write  rewrite them
"""
import bisect, hashlib, json, re, runpy, struct, sys
from pathlib import Path
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = "research/data-windows/dep-rust-core-dyn-debug-vtables.json"
NAMES = [("3numy", "u64"), ("3numx", "i64"), ("3numh", "u8"), ("3numm", "u32"),
         ("fmtuNtB5_5Debug", "()"), ("fmtNtB5_5ErrorNtB5_5Debug", "core::fmt::Error"), ("5floatd", "f64"),
         ("fmtcNtB5_5Debug", "char"), ("15TryFromIntError", "core::num::TryFromIntError"),
         ("11LayoutError", "core::alloc::LayoutError")]
ALIASES = {"core::num::TryFromIntError": "<core::num::error::TryFromIntError as core::fmt::Debug>::fmt",
           "core::alloc::LayoutError": "<core::alloc::layout::LayoutError as core::fmt::Debug>::fmt"}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def probe_vtables():
    """Each 32-byte vtable in probe.o whose one method is a local v0 core function body."""
    raw = (HERE / "probe.o").read_bytes()
    elf = ELFFile(open(HERE / "probe.o", "rb"))
    syms = elf.get_section_by_name(".symtab")
    out = []
    for sec in elf.iter_sections():
        if not sec.name.startswith(".rela.data.rel.ro"):
            continue
        tgt = elf.get_section(sec["sh_info"])
        rels = list(sec.iter_relocations())
        if tgt["sh_size"] != 32 or len(rels) != 1:
            continue
        r = rels[0]
        sy = syms.get_symbol(r["r_info_sym"])
        if (r["r_offset"], r["r_info_type"], r["r_addend"]) != (24, 1, 0):
            continue
        fsec = None
        if sy["st_info"]["type"] == "STT_SECTION":
            fsec = elf.get_section(sy["st_shndx"])
            name = fsec.name[len(".text."):]
        else:
            name = sy.name
        kind = [t for k, t in NAMES if k in name]
        if not name.startswith("_RNv") or len(kind) != 1:
            continue
        mask = set()
        frel = elf.get_section_by_name(".rela" + fsec.name) if fsec else None
        for fr in (frel.iter_relocations() if frel else []):
            mask |= set(range(fr["r_offset"], fr["r_offset"] + 4))
        out.append({"symbol": name, "type": kind[0], "section": tgt.name, "file_offset": tgt["sh_offset"],
                    "bytes": tgt.data(), "fn_body": fsec.data() if fsec else None, "fn_mask": mask})
    return raw, out


def registry(moved_back=False):
    """The code windows and the data ranges; moved_back gives windows the owner they had before later owner moves."""
    reg = json.loads((ROOT / "research/byte-windows.json").read_bytes())
    ws = list(reg["windows"])
    for s in reg["shards"]:
        ws += json.loads((ROOT / s).read_bytes())["windows"]
    ws = sorted((w for w in ws if w.get("target") == "node115"), key=lambda w: w["start"])
    if moved_back:
        ws = runpy.run_path(str(HERE.parent / "RE-001-node115-function-owners/moved.py"))["restore"](ws)
    dreg = json.loads((ROOT / "research/data-windows.json").read_bytes())
    ds = list(dreg.get("data_windows", []))
    for s in dreg["shards"]:
        if s != SHARD:
            x = json.loads((ROOT / s).read_bytes())
            ds += x.get("data_windows", x.get("windows", []))
    ds = sorted((d["address"], d["address"] + d["size"], d["id"]) for d in ds if d.get("target") == "node115")
    return ws, ds


def lea_xrefs(code, base, lo, hi):
    """RIP-relative LEA sites whose destination lies in [lo, hi)."""
    out = {}
    for m in re.finditer(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", code):
        p = m.start()
        dest = base + p + 7 + struct.unpack_from("<i", code, p + 3)[0]
        if lo <= dest < hi:
            out.setdefault(dest, []).append(base + p)
    return out


def masked_diff(target, body, mask):
    return [i for i in range(len(body)) if target[i] != body[i] and i not in mask]


def compute(moved_back=False):
    blob = TARGET.read_bytes()
    assert sha(blob) == TARGET_SHA, "target digest"
    elf = ELFFile(open(TARGET, "rb"))
    text, rr = elf.get_section_by_name(".text"), elf.get_section_by_name(".data.rel.ro")
    ta, to, tsz = text["sh_addr"], text["sh_offset"], text["sh_size"]
    ra, ro, rsz = rr["sh_addr"], rr["sh_offset"], rr["sh_size"]
    dyn = {r["r_offset"]: (r["r_info_type"], r["r_addend"]) for r in elf.get_section_by_name(".rela.dyn").iter_relocations()}
    raw, probes = probe_vtables()
    ws, ds = registry(moved_back)
    starts, dstarts = [w["start"] for w in ws], [d[0] for d in ds]

    def window_at(va):
        i = bisect.bisect_right(starts, va) - 1
        return ws[i] if i >= 0 and ws[i]["start"] <= va < ws[i]["end"] else None

    def data_cover(a, n):
        i = bisect.bisect_right(dstarts, a + n - 1) - 1
        return ds[i][2] if i >= 0 and ds[i][1] > a else None

    xref = lea_xrefs(blob[to:to + tsz], ta, ra, ra + rsz)
    log, checks, good = [], {}, {}
    for pv in probes:
        n = len(pv["fn_body"]) if pv["fn_body"] is not None else None
        rows = []
        for w in ws:
            label = w.get("label", "")
            named = pv["symbol"] in label or (pv["type"] in ALIASES and label.startswith(ALIASES[pv["type"]]))
            if named and "unmatched" not in label.lower():
                d = None
                if n is not None and w["end"] - w["start"] == n:
                    d = len(masked_diff(blob[to + w["start"] - ta: to + w["start"] - ta + n], pv["fn_body"], pv["fn_mask"]))
                rows.append({"address": hex(w["start"]), "window": w["id"], "size": w["end"] - w["start"],
                             "masked_differences_to_probe_body": d})
                good[w["start"]] = pv
        checks[pv["symbol"]] = rows
        log.append("probe %s: header %s, method %s (%s B, %d relocation bytes masked); #115 windows naming this symbol %d, of probe size %d, masked-equal to the probe body %d"
                   % (pv["type"], pv["bytes"][:24].hex(), pv["symbol"], "external" if n is None else n, len(pv["fn_mask"]), len(rows),
                      sum(r["size"] == n for r in rows), sum(r["masked_differences_to_probe_body"] == 0 for r in rows)))
    found, rejected = [], []
    for slot, (kind, addend) in sorted(dyn.items()):
        if kind != 8 or addend not in good or not ra + 24 <= slot < ra + rsz:
            continue
        pv, a = good[addend], slot - 24
        tb = blob[ro + a - ra: ro + a - ra + 32]
        reason = None
        if any(a + k in dyn for k in (0, 8, 16)):
            reason = "relocation in a header word"
        elif tb[:24] != pv["bytes"][:24]:
            reason = "header words differ"
        elif tb[24:] != bytes(8) or pv["bytes"][24:] != bytes(8):
            reason = "method word not zero-filled"
        if reason:
            rejected.append({"address": hex(a), "method": hex(addend), "reason": reason, "header": tb[:24].hex()})
            continue
        users = []
        for site in xref.get(a, []):
            w = window_at(site)
            users.append({"site": hex(site), "window": w["id"] if w else None, "component": w.get("component") if w else None})
        comps = sorted({u["component"] for u in users if u["component"]})
        found.append({"address": hex(a), "size": 32, "type": pv["type"], "method": hex(addend), "symbol": pv["symbol"],
                      "obj_size": struct.unpack_from("<Q", tb, 8)[0], "source_section": pv["section"],
                      "source_offset": pv["file_offset"], "sha256": sha(tb), "already_registered_as": data_cover(a, 32),
                      "users": users, "component": comps[0] if len(comps) == 1 else "foundation",
                      "relocations": [{"offset": 24, "kind": 8, "width": 8, "addend": addend}]})
    return raw, probes, checks, found, rejected, log


def drop_later_windows(found, saved):
    """Forget windows registered later over users that had none in the saved records, and the owner they gave."""
    old = {f["address"]: f for key in ("data", "already_registered") for f in json.loads(saved)[key]}
    for f in found:
        for u, v in zip(f["users"], old.get(f["address"], {"users": []})["users"]):
            if v["window"] is None:
                u.update(window=None, component=None)
        comps = sorted({u["component"] for u in f["users"] if u["component"]})
        f["component"] = comps[0] if len(comps) == 1 else "foundation"


def render(saved=None):
    raw, probes, checks, found, rejected, log = compute(saved is not None)
    if saved is not None:
        drop_later_windows(found, saved)
    new = [f for f in found if not f["already_registered_as"]]
    for f in found:
        log.append("vtable %s <%s as Debug> method %s users %d component %s%s"
                   % (f["address"], f["type"], f["method"], len(f["users"]), f["component"],
                      " ALREADY REGISTERED " + f["already_registered_as"] if f["already_registered_as"] else ""))
    for r in rejected:
        log.append("rejected %s method %s: %s (%s)" % (r["address"], r["method"], r["reason"], r["header"]))
    types = sorted({p["type"] for p in probes})
    summary = {"probe_vtables": len(probes), "matching_vtables": len(found), "already_registered": len(found) - len(new),
               "new_windows": len(new), "new_bytes": 32 * len(new), "rejected_slots": len(rejected),
               "new_by_type": {t: sum(f["type"] == t for f in new) for t in types},
               "new_by_component": {c: sum(f["component"] == c for f in new) for c in sorted({f["component"] for f in new})}}
    log.append("summary " + json.dumps(summary, sort_keys=True))
    records = {"target": {"path": "artifacts/node/115/hl-node", "sha256": TARGET_SHA},
               "probe": {"path": REL + "/probe.o", "sha256": sha(raw)}, "summary": summary,
               "method_checks": checks, "data": new,
               "already_registered": [f for f in found if f["already_registered_as"]], "rejected": rejected}
    windows = []
    for i, f in enumerate(new):
        windows.append({
            "id": "node115-core-dyn-debug-vtable-" + f["address"][2:], "target": "node115",
            "component": f["component"], "dependency": "rust-core",
            "label": "core::fmt::Debug trait-object vtable for %s (no drop, size %d, method %s at %s)"
                     % (f["type"], f["obj_size"], f["symbol"], f["method"]),
            "section": ".data.rel.ro", "address": int(f["address"], 16), "size": 32, "target_body_sha256": f["sha256"],
            "source": {"path": REL + "/probe.o", "encoding": "binary", "offset": f["source_offset"], "length": 32,
                       "body_sha256": f["sha256"]},
            "source_kind": "rustc 1.95.0 compiled vtable in probe.o (opt-level 3); the method word is a zero-filled "
                           "R_X86_64_RELATIVE slot whose addend comes from #115 .rela.dyn",
            "boundary_basis": "Complete 32-byte dyn Debug vtable (null drop, size, align, fmt); the fmt word points at "
                              "the start of a registered byte window that names the probe method symbol",
            "evidence": REL + "/records.json",
            "relocations": {"path": REL + "/records.json", "pointer": ["data", i, "relocations"]}})
    return (json.dumps(records, indent=1, sort_keys=True) + "\n",
            json.dumps({"schema_version": 1, "windows": [], "data_windows": windows}, indent=1, sort_keys=True) + "\n", "\n".join(log) + "\n")


# Users without a window when records.json was written. An erased window changes this count.
UNOWNED = 142


def as_recorded(text, saved):
    """records.json text, without windows registered later over code that had none when saved was written.

    Such a window names a user of a vtable; it changes neither the vtable nor its match. A recorded user must stay.
    """
    doc, old = json.loads(text), json.loads(saved)
    if sum(u["window"] is None for key in ("data", "already_registered") for f in old[key] for u in f["users"]) != UNOWNED:
        raise ValueError("a recorded window was erased")
    for key in ("data", "already_registered"):
        for f, g in zip(doc[key], old[key]):
            for u, v in zip(f["users"], g["users"]):
                if v["window"] is None:
                    u.update(window=None, component=None)
            comps = sorted({u["component"] for u in f["users"] if u["component"]})
            f["component"] = comps[0] if len(comps) == 1 else "foundation"
    doc["summary"]["new_by_component"] = {
        c: sum(f["component"] == c for f in doc["data"])
        for c in sorted({f["component"] for f in doc["data"]})
    }
    return json.dumps(doc, indent=1, sort_keys=True) + "\n"


def main(write):
    saved = None if write else (HERE / "records.json").read_text()
    rec, shard, log = render(saved)
    if not write:
        rec = as_recorded(rec, saved)
    files = [(HERE / "records.json", rec), (ROOT / SHARD, shard), (HERE / "offline.log", log)]
    for path, text in files:
        if write:
            path.write_text(text)
        else:
            assert path.read_text() == text, "%s differs from a fresh run" % path.name
    print(log.splitlines()[-1])


if __name__ == "__main__":
    main("--write" in sys.argv)
