"""RE-002 #11390: multi-slot alloc/std trait-object vtables in node #115.

python3 packet.py          recompute and compare with records.json, offline.log and the shard
python3 packet.py --write  rewrite them
"""
import bisect, hashlib, json, re, struct, sys
from pathlib import Path
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = "research/data-windows/dep-lib-multi-method-vtables.json"
STRERR = "alloc::boxed::convert::StringError (From<String> for Box<dyn Error + Send + Sync>)"
ALIASES = {
    "_ZN4core3fmt5Write9write_fmt": ["_RNvYNtNtCslNYArtu3iFV_5alloc6string6StringNtNtCsgEmfK2I1SDS_4core3fmt5Write9write_fmtB6_"],
    "_RNvXsZ_NtCslNYArtu3iFV_5alloc6stringNtB5_6StringNtNtCsgEmfK2I1SDS_4core3fmt5Write9write_str":
        ["<alloc::string::String as core::fmt::Write>::write_str ("],
    "_RNvXsZ_NtCslNYArtu3iFV_5alloc6stringNtB5_6StringNtNtCsgEmfK2I1SDS_4core3fmt5Write10write_char":
        ["<alloc::string::String as core::fmt::Write>::write_char ("],
}


def WITHDRAWN(shard):
    """vaults-relro shards: their owner (vaults-lead) is withdrawing every row that doubles a library window."""
    return "vaults-relro" in shard


def kind_of(size, key):
    """(Self, trait, dependency) of a probe vtable from its size and first method symbol."""
    if "convert" in key and size == 88:
        return STRERR, "core::error::Error", "rust-alloc"
    if "convert" in key and size == 32:
        return STRERR, "core::fmt::Display", "rust-alloc"
    if "io5errorNtB2_5Error" in key and "Debug" in key:
        return "std::io::Error", "core::fmt::Debug", "rust-std"
    if "io5errorNtB5_5Error" in key and "Display" in key:
        return "std::io::Error", "core::fmt::Display", "rust-std"
    if "Write9write_str" in key:
        return "alloc::string::String", "core::fmt::Write", "rust-alloc"
    raise AssertionError(key)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def legacy(name):
    return name.startswith("_ZN")


def probe():
    """Vtables of both codegen-unit objects; slot bodies resolve in the same object first, then in the other one."""
    names = ("probe.o", "probe-cgu1.o")
    raw = b"".join((HERE / n).read_bytes() for n in names)
    elfs = [ELFFile(open(HERE / n, "rb")) for n in names]

    def body(obj, sec):
        mask = set()
        rs = obj.get_section_by_name(".rela" + sec.name)
        for r in (rs.iter_relocations() if rs else []):
            mask |= set(range(r["r_offset"], r["r_offset"] + 4))
        return sec.data(), mask

    defined = []
    for obj in elfs:
        d = {}
        for sy in obj.get_section_by_name(".symtab").iter_symbols():
            if sy["st_info"]["type"] == "STT_FUNC" and sy["st_shndx"] != "SHN_UNDEF":
                d[sy.name] = body(obj, obj.get_section(sy["st_shndx"]))
        defined.append(d)

    vts = {}
    for k, (name, elf) in enumerate(zip(names, elfs)):
        syms = elf.get_section_by_name(".symtab")
        for sec in elf.iter_sections():
            if not sec.name.startswith(".rela.data.rel.ro"):
                continue
            tgt = elf.get_section(sec["sh_info"])
            slots = []
            for r in sec.iter_relocations():
                assert r["r_info_type"] == 1 and r["r_addend"] == 0
                sy = syms.get_symbol(r["r_info_sym"])
                if sy["st_info"]["type"] == "STT_SECTION":
                    s = elf.get_section(sy["st_shndx"])
                    if s.name.startswith(".data.rel.ro"):
                        slots.append({"offset": r["r_offset"], "kind": "vtable", "ref": name + ":" + s.name})
                        continue
                    sym = s.name[len(".text."):]
                    b, m = body(elf, s)
                else:
                    sym = sy.name
                    b, m = defined[k].get(sym) or defined[1 - k].get(sym) or (None, set())
                slots.append({"offset": r["r_offset"], "kind": "fn", "symbol": sym, "body": b, "mask": m})
            slots.sort(key=lambda x: x["offset"])
            key = [x for x in slots if x["offset"] == 24][0]["symbol"]
            me, tr, dep = kind_of(tgt["sh_size"], key)
            vts[name + ":" + tgt.name] = {"section": name + ":" + tgt.name, "object": name, "offset": tgt["sh_offset"],
                                         "bytes": tgt.data(), "slots": slots, "self": me, "trait": tr, "dependency": dep}
    return raw, vts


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


def compute():
    blob = TARGET.read_bytes()
    assert sha(blob) == TARGET_SHA, "target digest"
    elf = ELFFile(open(TARGET, "rb"))
    text, rr = elf.get_section_by_name(".text"), elf.get_section_by_name(".data.rel.ro")
    ta, to, tsz = text["sh_addr"], text["sh_offset"], text["sh_size"]
    ra, ro, rsz = rr["sh_addr"], rr["sh_offset"], rr["sh_size"]
    dyn = {r["r_offset"]: (r["r_info_type"], r["r_addend"]) for r in elf.get_section_by_name(".rela.dyn").iter_relocations()}
    raw, vts = probe()
    ws, ds = registry()
    wstart = {w["start"]: w for w in ws}
    starts = [w["start"] for w in ws]
    dstarts = [d[0] for d in ds]

    def data_cover(a, n):
        i = bisect.bisect_right(dstarts, a + n - 1) - 1
        return ds[i][2] if i >= 0 and ds[i][1] > a else None

    def window_at(va):
        i = bisect.bisect_right(starts, va) - 1
        return ws[i] if i >= 0 and ws[i]["start"] <= va < ws[i]["end"] else None

    cache = {}

    def slot_ok(sl, addend):
        k = (sl["symbol"], addend)
        if k not in cache:
            w = wstart.get(addend)
            res = None
            if w and "unmatched" not in w.get("label", "").lower():
                label = w.get("label", "")
                n = w["end"] - w["start"]
                if sl["body"] is not None and n == len(sl["body"]):
                    tb = blob[to + addend - ta: to + addend - ta + n]
                    if all(tb[i] == sl["body"][i] or i in sl["mask"] for i in range(n)):
                        res = {"basis": "body equal to probe outside relocation fields", "window": w["id"], "size": n}
                if res is None:
                    base = sl["symbol"].split("17h")[0] if legacy(sl["symbol"]) else sl["symbol"]
                    keys = ([] if legacy(sl["symbol"]) else [sl["symbol"]]) + ALIASES.get(base, [])
                    if any(key in label for key in keys):
                        res = {"basis": "window label names the probe symbol", "window": w["id"], "size": n}
                    toks = [t for t in label.split() if t.startswith("_R")]
                    if res is None and not legacy(sl["symbol"]) and toks and len(toks[0]) >= 80 and sl["symbol"].startswith(toks[0]):
                        res = {"basis": "window label is a truncated prefix (%d chars) of the probe v0 symbol" % len(toks[0]),
                               "window": w["id"], "size": n}
            cache[k] = res
        return cache[k]

    xref = lea_xrefs(blob[to:to + tsz], ta, ra, ra + rsz)
    order = sorted(vts.values(), key=lambda v: (any(s["kind"] == "vtable" for s in v["slots"]), v["section"]))
    matched, found, rejected, log = {}, [], [], []
    for pv in order:
        n = len(pv["bytes"])
        offs = [s["offset"] for s in pv["slots"]]
        log.append("probe <%s as %s>: %d B, size/align words %s, slots %s" % (
            pv["self"], pv["trait"], n, pv["bytes"][8:24].hex(),
            ", ".join("%d:%s" % (s["offset"], s.get("symbol", s.get("ref"))[:90]) for s in pv["slots"])))
        m24 = [s for s in pv["slots"] if s["offset"] == 24][0]
        count = 0
        for slot, (kind, addend) in sorted(dyn.items()):
            if kind != 8 or not ra + 24 <= slot < ra + rsz or not slot_ok(m24, addend):
                continue
            a = slot - 24
            if any(f["address"] == hex(a) for f in found):
                log.append("  %s already matched by an earlier probe vtable; credited once" % hex(a))
                continue
            tb = blob[ro + a - ra: ro + a - ra + n]
            reason, per = None, []
            relocs = [o for o in range(0, n, 8) if a + o in dyn]
            if relocs != offs or any(dyn[a + o][0] != 8 for o in offs):
                reason = "relocation offsets %s, probe %s" % (relocs, offs)
            elif any(tb[i] != pv["bytes"][i] for i in range(n) if i // 8 * 8 not in offs):
                reason = "non-pointer words differ (%s)" % tb[8:24].hex()
            elif any(tb[o:o + 8] != bytes(8) for o in offs):
                reason = "pointer word not zero-filled"
            if reason is None:
                for s in pv["slots"]:
                    ad = dyn[a + s["offset"]][1]
                    if s["kind"] == "vtable":
                        ok = ad in matched.get(s["ref"], {})
                        per.append({"offset": s["offset"], "addend": hex(ad), "basis": "matched supertrait vtable" if ok else None})
                    else:
                        r = slot_ok(s, ad)
                        per.append(dict({"offset": s["offset"], "addend": hex(ad), "symbol": s["symbol"]}, **(r or {"basis": None})))
                    if per[-1]["basis"] is None:
                        reason = "slot %d (%s) not accepted" % (s["offset"], hex(ad))
                        break
            if reason:
                rejected.append({"address": hex(a), "probe": "<%s as %s>" % (pv["self"], pv["trait"]), "reason": reason})
                continue
            users = []
            for site in xref.get(a, []):
                w = window_at(site)
                users.append({"site": hex(site), "window": w["id"] if w else None, "component": w.get("component") if w else None})
            comps = sorted({u["component"] for u in users if u["component"]})
            matched.setdefault(pv["section"], {})[a] = 1
            count += 1
            found.append({"address": hex(a), "size": n, "self": pv["self"], "trait": pv["trait"], "dependency": pv["dependency"],
                          "obj_size": struct.unpack_from("<Q", tb, 8)[0], "source_section": pv["section"],
                          "source_object": pv["object"], "source_offset": pv["offset"], "sha256": sha(tb), "already_registered_as": data_cover(a, n),
                          "slots": per, "users": users, "component": comps[0] if len(comps) == 1 else "foundation",
                          "relocations": [{"offset": o, "kind": 8, "width": 8, "addend": int(p["addend"], 16)} for o, p in zip(offs, per)]})
        log.append("  matching #115 vtables %d" % count)
    return raw, found, rejected, log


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
    raw, found, rejected, log = compute()
    if saved is not None:
        drop_later_windows(found, saved)
    new = [f for f in found if not f["already_registered_as"]]
    for f in found:
        log.append("vtable %s <%s as %s> %d B slots %s users %d component %s%s" % (
            f["address"], f["self"], f["trait"], f["size"],
            " ".join("%d=%s[%s]" % (s["offset"], s["addend"], s["basis"].split()[0]) for s in f["slots"]),
            len(f["users"]), f["component"], " ALREADY REGISTERED " + f["already_registered_as"] if f["already_registered_as"] else ""))
    for r in rejected:
        log.append("rejected %s %s: %s" % (r["address"], r["probe"], r["reason"]))
    kinds = sorted({"<%s as %s>" % (f["self"], f["trait"]) for f in found})
    summary = {"matching_vtables": len(found), "already_registered": len(found) - len(new), "new_windows": len(new),
               "new_bytes": sum(f["size"] for f in new), "rejected_candidates": len(rejected),
               "new_by_kind": {k: sum("<%s as %s>" % (f["self"], f["trait"]) == k for f in new) for k in kinds},
               "new_by_component": {c: sum(f["component"] == c for f in new) for c in sorted({f["component"] for f in new})}}
    log.append("summary " + json.dumps(summary, sort_keys=True))
    records = {"target": {"path": "artifacts/node/115/hl-node", "sha256": TARGET_SHA},
               "probe": {"paths": [REL + "/probe.o", REL + "/probe-cgu1.o"], "sha256_of_concatenation": sha(raw)}, "summary": summary, "data": new,
               "already_registered": [f for f in found if f["already_registered_as"]], "rejected": rejected}
    windows = []
    for i, f in enumerate(new):
        windows.append({
            "id": "node115-lib-vtable-" + f["address"][2:], "target": "node115",
            "component": f["component"], "dependency": f["dependency"],
            "label": "%s trait-object vtable for %s (%d B, %d pointer slots)" % (f["trait"], f["self"], f["size"], len(f["slots"])),
            "section": ".data.rel.ro", "address": int(f["address"], 16), "size": f["size"], "target_body_sha256": f["sha256"],
            "source": {"path": REL + "/" + f["source_object"], "encoding": "binary", "offset": f["source_offset"], "length": f["size"],
                       "body_sha256": f["sha256"]},
            "source_kind": "rustc 1.95.0 compiled vtable in probe.o or probe-cgu1.o (opt-level 3); pointer words are zero-filled "
                           "R_X86_64_RELATIVE slots whose addends come from #115 .rela.dyn",
            "boundary_basis": "Complete vtable: relocation offsets and non-pointer words equal the probe vtable; every pointer "
                              "lands on a registered window equal to the probe function outside relocations or naming its "
                              "v0 symbol, or on a matched supertrait vtable",
            "evidence": REL + "/records.json",
            "relocations": {"path": REL + "/records.json", "pointer": ["data", i, "relocations"]}})
    return (json.dumps(records, indent=1, sort_keys=True) + "\n",
            json.dumps({"schema_version": 1, "windows": [], "data_windows": windows}, indent=1, sort_keys=True) + "\n", "\n".join(log) + "\n")


def as_recorded(text, saved):
    """records.json text, without windows registered later over code that had none when saved was written.

    Such a window names a user of a vtable; it changes neither the vtable nor its match. A recorded user must stay.
    """
    doc, old = json.loads(text), json.loads(saved)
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
