#!/usr/bin/env python3
"""Same-extent comparison of the rebuilt per-user open-order count decrement (four copies) with node #115.

--generate DEPS  read the rebuilt objects (build.sh output), write rebuilt.bin and match.json.
--object DEPS    check that fresh build objects equal rebuilt.bin and the match.json relocations.
--verify         recheck match.json and rebuilt.bin against the target without any build.

Every record has the target length and equals the target outside relocation fields; any byte that
differs is listed per record as differing_unmasked_offsets. Each relocation destination in the target is
then read and checked: calls and pointers against the registered window named in EXPECT or another
record of this packet, GOT loads through .rela.dyn, libc calls through .rela.plt, and constants
without relocations of their own against the bytes of the rebuilt object. The rest is listed as
unbound with its destination. rebuilt.bin holds the objects as compiled; no field is filled from the
target. Static analysis only. MIT.
"""
import argparse, glob, hashlib, json, os, struct, sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))
from elf_index import sections  # noqa: E402

def _strict_object_pairs_265_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



HERE = os.path.dirname(os.path.abspath(__file__))
TARGET = os.path.join(ROOT, "artifacts/node/115/hl-node")
BIN, OUT = os.path.join(HERE, "rebuilt.bin"), os.path.join(HERE, "comparison.json")
# name, section pattern, start, end
FUNCS = [
    ("Outer::note_a1", "5Outer7note_a1", 0x5913430, 0x591367a),
    ("Outer::note_b0", "5Outer7note_b0", 0x5913680, 0x59138c7),
    ("Outer::note_a0", "5Outer7note_a0", 0x59138d0, 0x5913b17),
    ("Outer::note_b1", "5Outer7note_b1", 0x5913b20, 0x5913d6a),
]
# symbol fragment -> registered windows it may name (two L1Map::entry instances share one fragment)
EXPECT = {
    "3map25IndexMap$LT$K$C$V$C$S$GT$4hash": ("node115-w4-thinlto-vendored-crates-4ef4560",),
    "21RawTable$LT$T$C$A$GT$4find": ("node115-rust-vendor-w5-vendored-crates-4eff000",),
    "8indexmap3map4core5entry18Entry$LT$K$C$V$GT$10or_default": ("node115-w21-ihb-582c250",),
    "6l1_map18L1Map$LT$K$C$V$GT$5entry": ("node115-fp-foundation-map-lookup-4dc85c0", "node115-fp-foundation-map-lookup-4dc7110"),
    "6l1_map26OccupiedEntry$LT$K$C$V$GT$12remove_entry": ("node115-fp-foundation-map-removal-4da8ba0",),
    "6l1_map18Entry$LT$K$C$V$GT$10or_default": ("node115-fp-w5-foundation-4da51e0",),
    "3map25BTreeMap$LT$K$C$V$C$A$GT$6insert": ("node115-harness-units-51d4750",),
    "4core6option13expect_failed": ("node115-std-1680bd0",),
}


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
                if not (sec.name.startswith(".text") and any(p in sec.name for _, p, _, _ in FUNCS)):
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


def differing(body, tgt, rels):
    masked = {i for r in rels for i in range(r["offset"], r["offset"] + 4)}
    return [i for i, (a, b) in enumerate(zip(body, tgt)) if i not in masked and a != b]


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
    """Starts of the EXPECT windows, read straight from the shard files."""
    want, out = {i for ids in EXPECT.values() for i in ids}, {}
    reg = json.load(open(os.path.join(ROOT, "research/byte-windows.json")), object_pairs_hook=_strict_object_pairs_265_0004)
    for doc in [reg] + [json.load(open(os.path.join(ROOT, p)), object_pairs_hook=_strict_object_pairs_265_0004) for p in reg["shards"]]:
        for w in doc["windows"]:
            if w["id"] in want and w.get("target") == "node115":
                out[w["id"]] = w["start"]
    return out


def bind(data, maps, starts, start, tgt, rels):
    secs, got, stubs = maps
    out, seen = [], {}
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
        wid = next((i for k, ids in EXPECT.items() if k in sym for i in ids if starts.get(i) == final), None)
        own = [f for f in FUNCS if f[2] == final and f[1] in sym]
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
            ok, how = seen.setdefault(sym, final) == final, how + "registered window " + wid
        else:
            how = "unbound: no registered window expected for this symbol"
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
            "differing_unmasked_offsets": differing(body, tgt, rels),
            "relocations_bound": sum(r["bound"] for r in rels), "relocations": rels})
        pos += len(body)
    return recs


def select(deps, data):
    text = next(s for s in sections(data) if s["name"] == ".text")
    objs, found = list(objects(deps)), []
    for name, pat, start, end in FUNCS:
        tgt = data[text["offset"] + start - text["address"]:text["offset"] + end - text["address"]]
        cands = [o for o in objs if pat in o[0]]
        hits = [o for o in cands if len(o[1]) == len(tgt)]
        if len(hits) != 1:
            raise SystemExit("%s: %d same-length candidates among sizes %s (target %d)"
                             % (name, len(hits), [len(o[1]) for o in cands], len(tgt)))
        found.append(hits[0])
    return found


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate")
    ap.add_argument("--object")
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--corrupt", action="store_true", help="flip one bit at every unmasked byte; each flip must be refused")
    ap.add_argument("--sizes", help="control: print the rebuilt sizes found in a deps directory")
    a = ap.parse_args()
    data = open(TARGET, "rb").read()
    if a.corrupt:
        text = next(s for s in sections(data) if s["name"] == ".text")
        doc, blob, n = json.load(open(OUT), object_pairs_hook=_strict_object_pairs_265_0004), open(BIN, "rb").read(), 0
        for r in doc["records"]:
            tgt = data[text["offset"] + r["start"] - text["address"]:][:r["bytes"]]
            body = blob[r["source_offset"]:][:r["bytes"]]
            masked = {i for x in r["relocations"] for i in range(x["offset"], x["offset"] + 4)}
            for i in range(len(body)):
                if i not in masked:
                    bad = body[:i] + bytes([body[i] ^ 1]) + body[i + 1:]
                    if unmasked_equal(bad, tgt, r["relocations"]):
                        raise SystemExit("corruption accepted at %s +%#x" % (r["name"], i))
                    n += 1
        print("corruption control: %d single-bit flips refused" % n)
        return 0
    if a.sizes:
        objs = list(objects(a.sizes))
        for name, pat, start, end in FUNCS:
            text = next(s for s in sections(data) if s["name"] == ".text")
            tgt = data[text["offset"] + start - text["address"]:][:end - start]
            for _, body, rels in (o for o in objs if pat in o[0]):
                print("control %s: target %d B, rebuilt %d B, unmasked bytes that differ: %s" % (
                    name, len(tgt), len(body), len(differing(body, tgt, rels)) if len(body) == len(tgt) else "sizes differ"))
        return 0
    if a.generate:
        found = select(a.generate, data)
        open(BIN, "wb").write(b"".join(f[1] for f in found))
        with open(OUT, "w") as f:
            json.dump({"target_sha256": sha(data), "records": build_records(found, data)}, f, indent=1)
            f.write("\n")
    doc, blob = json.load(open(OUT), object_pairs_hook=_strict_object_pairs_265_0004), open(BIN, "rb").read()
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
        d = r["differing_unmasked_offsets"]
        print("%s %#x..%#x: %d B, raw equal %d, masked %d, unmasked equal %s, %d unmasked bytes differ in +%#x..+%#x, "
              "relocations bound %d/%d" % (r["name"], r["start"], r["end"], r["bytes"], r["raw_equal_bytes"],
                                           r["masked_bytes"], r["unmasked_equal"], len(d), min(d or [0]), max(d or [0]),
                                           r["relocations_bound"], len(r["relocations"])))
        for x in r["relocations"]:
            if not x["bound"]:
                print("  UNBOUND +%#x %s -> %s %s" % (x["offset"], x["symbol"][-60:], x["destination"], x["resolution"]))
    print("comparison.json reproduces:", again == doc)
    return 0 if again == doc else 1


if __name__ == "__main__":
    sys.exit(main())
