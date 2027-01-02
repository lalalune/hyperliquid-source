#!/usr/bin/env python3
"""Relocation-qualified byte match of the rebuilt typed IndexedArtifact readers with node #115.

--generate DEPS  read the rebuilt objects (build.sh output), write rebuilt.bin and match.json.
--object DEPS    check that fresh build objects equal rebuilt.bin and the match.json relocations.
--verify         recheck match.json and rebuilt.bin against the target without any build.

Bytes outside relocation fields must equal the target. Each relocation destination in the target is
then read and checked: calls and pointers against a registered node115 window that starts at the
destination or another record of this packet, GOT loads through .rela.dyn, libc calls through
.rela.plt, and constants without relocations of their own against the bytes of the rebuilt object.
The rest is listed as unbound with its destination. rebuilt.bin holds the objects as compiled; no
field is filled from the target. Static analysis only. MIT.
"""
import argparse, glob, hashlib, json, os, struct, sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))
from elf_index import sections  # noqa: E402

def _strict_object_pairs_266_0034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



HERE = os.path.dirname(os.path.abspath(__file__))
TARGET = os.path.join(ROOT, "artifacts/node/115/hl-node")
BIN, OUT = os.path.join(HERE, "rebuilt.bin"), os.path.join(HERE, "match.json")
# name, section pattern, start, end
FUNCS = [
    ("Indexed<NodeMetadata>::deserialize<Value>", ("7IndexedNtB6_12NodeMetadataE", "5ValueE"), 0x14FFDA0, 0x14FFEB8),
    ("Indexed<VisorMetadata>::deserialize<Value>", ("7IndexedNtB6_13VisorMetadataE", "5ValueE"), 0x14FFEC0, 0x14FFFD0),
    ("Indexed<HotfixMetadata>::deserialize<Value>", ("7IndexedNtB6_14HotfixMetadataE", "5ValueE"), 0x14FFFD0, 0x15000DA),
    ("Indexed<PublisherBinaryMetadata>::deserialize<Value>", ("7IndexedNtB6_23PublisherBinaryMetadataE", "5ValueE"), 0x15000E0, 0x15001E7),
    ("Value::deserialize_struct<IndexedArtifactSerde visitor>", ("18deserialize_struct", "20IndexedArtifactSerdeNt"), 0x14FF880, 0x14FF972),
    ("IndexedArtifactContentSerde visitor visit_enum<EnumDeserializer>", ("10visit_enum", "27IndexedArtifactContentSerde"), 0x15001F0, 0x1500465),
]


def hit(name, pats):
    return all(p in name for p in pats)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def objects(deps):
    from elftools.elf.elffile import ELFFile
    for path in sorted(glob.glob(os.path.join(deps, "*.rcgu.o"))):
        with open(path, "rb") as f:
            if f.read(4) != b"\x7fELF":
                continue
            f.seek(0)
            elf = ELFFile(f)
            symtab = elf.get_section_by_name(".symtab")
            for sec in elf.iter_sections():
                if not (sec.name.startswith(".text") and any(hit(sec.name, p) for _, p, _, _ in FUNCS)):
                    continue
                rels, rs = [], elf.get_section_by_name(".rela" + sec.name)
                for r in (rs.iter_relocations() if rs else []):
                    sym = symtab.get_symbol(r["r_info_sym"])
                    ds = elf.get_section(sym["st_shndx"]) if isinstance(sym["st_shndx"], int) else None
                    name = sym.name or ds.name
                    rec = {"offset": r["r_offset"], "type": r["r_info_type"], "addend": r["r_addend"],
                           "symbol": name}
                    if "anon." in name and ds and not elf.get_section_by_name(".rela" + ds.name):
                        at = sym["st_value"] + (r["r_addend"] + 4 if not sym.name else 0)
                        size = sym["st_size"] or len(ds.data()) - at
                        rec["rodata_hex"] = ds.data()[at:at + size].hex()
                    rels.append(rec)
                yield sec.name, sec.data(), sorted(rels, key=lambda r: r["offset"])


def stable(name):
    return name.split("17h")[0].split(".llvm.")[0]


def unmasked_equal(body, tgt, rels):
    masked = {i for r in rels for i in range(r["offset"], r["offset"] + 4)}
    return len(body) == len(tgt) and all(a == b for i, (a, b) in enumerate(zip(body, tgt)) if i not in masked)


def target_maps(data):
    secs = {s["name"]: s for s in sections(data)}
    ds, st = secs[".dynsym"], secs[".dynstr"]

    def rows(name):
        s = secs[name]
        for pos in range(s["offset"], s["offset"] + s["size"], 24):
            o, info, add = struct.unpack_from("<QQq", data, pos)
            n = struct.unpack_from("<I", data, ds["offset"] + (info >> 32) * 24)[0]
            yield o, info & 0xFFFFFFFF, add, data[st["offset"] + n:data.index(b"\0", st["offset"] + n)].decode()
    got = {o: ("rel", add) if kind == 8 else ("sym", n) for o, kind, add, n in rows(".rela.dyn") if kind in (6, 8)}
    plt = {o: n for o, _, _, n in rows(".rela.plt")}
    p, stubs = secs[".plt"], {}
    for a in range(p["address"], p["address"] + p["size"], 16):
        off = p["offset"] + a - p["address"]
        if data[off:off + 2] == b"\xff\x25":
            stubs[a] = plt.get(a + 6 + struct.unpack_from("<i", data, off + 2)[0])
    return secs, got, stubs


def vread(data, secs, addr, n):
    for s in secs.values():
        if s["address"] and s["name"] != ".bss" and s["address"] <= addr < s["address"] + s["size"]:
            o = s["offset"] + addr - s["address"]
            return data[o:o + n]
    return None


def window_starts():
    """Start address -> id of every registered node115 window, read from the shard files."""
    out = {}
    reg = json.load(open(os.path.join(ROOT, "research/byte-windows.json")), object_pairs_hook=_strict_object_pairs_266_0034)
    for doc in [reg] + [json.load(open(os.path.join(ROOT, p)), object_pairs_hook=_strict_object_pairs_266_0034) for p in reg["shards"]]:
        for w in doc["windows"]:
            if w.get("target") == "node115":
                out.setdefault(w["start"], w["id"])
    return out


def bind(data, maps, starts, start, tgt, rels):
    secs, got, stubs = maps
    out = []
    for r in rels:
        sym, field = r["symbol"], struct.unpack_from("<i", tgt, r["offset"])[0]
        # The addend of a section symbol selects the constant; rodata_hex already starts there.
        dest = start + r["offset"] + 4 + field
        if r["addend"] != -4 and "rodata_hex" not in r:
            dest -= r["addend"] + 4
        final, how, ok = dest, "", False
        if r["type"] == 9:
            kind, val = got.get(dest, ("", None))
            final, how = val if kind == "rel" else None, ".rela.dyn RELATIVE to "
            if kind == "sym":
                ok, how = val == sym, ".rela.dyn GLOB_DAT " + sym
        wid = starts.get(final)
        own = [f for f in FUNCS if f[2] == final and hit(sym, f[1])]
        if ok:
            pass
        elif "rodata_hex" in r:
            want = bytes.fromhex(r["rodata_hex"])
            ok, how = vread(data, secs, dest, len(want)) == want, "constant equal to the rebuilt object (%d B)" % len(want)
        elif dest in stubs:
            ok, how = stubs[dest] == sym, ".plt stub of JUMP_SLOT " + sym
        elif own:
            ok, how = True, how + "record %s of this packet" % own[0][0]
        elif wid:
            ok, how = True, how + "registered window " + wid
        else:
            how = "unbound: no registered node115 window starts at the destination"
        out.append(dict(r, destination=hex(dest), bound=ok, resolution=how))
    return out


def build_records(found, data):
    """found: list of (section, body, rels) in FUNCS order."""
    maps, starts = target_maps(data), window_starts()
    text, recs, pos = maps[0][".text"], [], 0
    for (name, _, start, end), (sec, body, rels) in zip(FUNCS, found):
        tgt = data[text["offset"] + start - text["address"]:text["offset"] + end - text["address"]]
        rels = bind(data, maps, starts, start, tgt, rels)
        recs.append({
            "name": name, "section": stable(sec), "start": start, "end": end, "bytes": end - start,
            "source_offset": pos, "source_body_sha256": sha(body), "target_body_sha256": sha(tgt),
            "raw_equal_bytes": sum(a == b for a, b in zip(body, tgt)), "masked_bytes": 4 * len(rels),
            "unmasked_equal": unmasked_equal(body, tgt, rels),
            "relocations_bound": sum(r["bound"] for r in rels), "relocations": rels})
        pos += len(body)
    return recs


def select(deps, data):
    text = next(s for s in sections(data) if s["name"] == ".text")
    objs, found = list(objects(deps)), []
    for name, pat, start, end in FUNCS:
        tgt = data[text["offset"] + start - text["address"]:text["offset"] + end - text["address"]]
        cands = [o for o in objs if hit(o[0], pat)]
        hits = [o for o in cands if unmasked_equal(o[1], tgt, o[2])]
        if len(hits) != 1:
            raise SystemExit("%s: %d matches among sizes %s (target %d)"
                             % (name, len(hits), [len(o[1]) for o in cands], len(tgt)))
        found.append(hits[0])
    return found


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate")
    ap.add_argument("--object")
    ap.add_argument("--verify", action="store_true")
    a = ap.parse_args()
    data = open(TARGET, "rb").read()
    if a.generate:
        found = select(a.generate, data)
        open(BIN, "wb").write(b"".join(f[1] for f in found))
        with open(OUT, "w") as f:
            json.dump({"target_sha256": sha(data), "records": build_records(found, data)}, f, indent=1)
            f.write("\n")
    doc, blob = json.load(open(OUT), object_pairs_hook=_strict_object_pairs_266_0034), open(BIN, "rb").read()
    if a.object:
        def key(rels):
            return [(r["offset"], r["type"], r["addend"], stable(r["symbol"])) for r in rels
                    if "anon." not in r["symbol"]]
        for rec, (sec, body, rels) in zip(doc["records"], select(a.object, data)):
            same = body == blob[rec["source_offset"]:][:rec["bytes"]] and key(rels) == key(rec["relocations"])
            print("object %s: %d B, equals rebuilt.bin and named relocations: %s" % (rec["name"], len(body), same))
            if not same:
                return 1
    drop = ("destination", "bound", "resolution")
    found = [(r["section"], blob[r["source_offset"]:][:r["bytes"]],
              [{k: v for k, v in x.items() if k not in drop} for x in r["relocations"]]) for r in doc["records"]]
    again = {"target_sha256": sha(data), "records": build_records(found, data)}
    for r in again["records"]:
        print("%s %#x..%#x: %d B, raw equal %d, masked %d, unmasked equal %s, relocations bound %d/%d" % (
            r["name"], r["start"], r["end"], r["bytes"], r["raw_equal_bytes"], r["masked_bytes"],
            r["unmasked_equal"], r["relocations_bound"], len(r["relocations"])))
        for x in r["relocations"]:
            if not x["bound"]:
                print("  UNBOUND +%#x %s -> %s %s" % (x["offset"], x["symbol"][-60:], x["destination"], x["resolution"]))
    def reproduces(cur, ref):
        if cur["target_sha256"] != ref["target_sha256"] or len(cur["records"]) != len(ref["records"]):
            return False
        fixed = ("name", "section", "start", "end", "bytes", "source_offset", "source_body_sha256",
                 "target_body_sha256", "raw_equal_bytes", "masked_bytes", "unmasked_equal")
        rel_fixed = ("offset", "type", "addend", "symbol", "destination", "rodata_hex")
        for a, d in zip(cur["records"], ref["records"]):
            if any(a.get(k) != d.get(k) for k in fixed):
                return False
            if a["relocations_bound"] < d["relocations_bound"] or len(a["relocations"]) != len(d["relocations"]):
                return False
            for ra, rd in zip(a["relocations"], d["relocations"]):
                if any(ra.get(k) != rd.get(k) for k in rel_fixed):
                    return False
                if rd["bound"]:
                    if not ra["bound"]:
                        return False
                    if "registered window " in rd["resolution"]:
                        if "registered window " not in ra["resolution"]:
                            return False
                    elif ra["resolution"] != rd["resolution"]:
                        return False
                elif ra["bound"]:
                    # A destination that was unbound when match.json was written may now be registered.
                    if "registered window " not in ra["resolution"]:
                        return False
                elif ra["resolution"] != rd["resolution"]:
                    return False
        return True

    ok = reproduces(again, doc)
    print("match.json reproduces:", ok)
    return 0 if ok and all(r["unmasked_equal"] for r in again["records"]) else 1


if __name__ == "__main__":
    sys.exit(main())
