#!/usr/bin/env python3
"""Relocation-qualified byte match of four std/alloc instances of the user-side FlatMap with node #115:
Vec::from_iter (0x5b838c0), flatten::and_then_or_clear (0x5b293d0), drop_in_place of the inner Sided
iterator (0x5b1b100) and drop_in_place of the FlatMap (0x5b0e280). The source is crate/ of this packet.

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

HERE = os.path.dirname(os.path.abspath(__file__))
TARGET = os.path.join(ROOT, "artifacts/node/115/hl-node")
BIN, OUT = os.path.join(HERE, "rebuilt.bin"), os.path.join(HERE, "match.json")
# name, section pattern, start, end
FUNCS = [
    ("<Vec<(u64, u64)> as SpecFromIterNested<_, FlatMap<vec::IntoIter<(usize, &Book)>, Sided<..>, _>>>::from_iter",
     ("spec_from_iter_nested..SpecFromIterNested", "9from_iter"), 0x5B838C0, 0x5B83B4E),
    ("core::iter::adapters::flatten::and_then_or_clear::<Sided<..>, (u64, u64), Sided::next>",
     ("flatten17and_then_or_clear",), 0x5B293D0, 0x5B298CD),
    ("drop_in_place::<Sided<Flatten<option::IntoIter<FilterMap<btree_map::IntoIter<u64, ()>, _>>>>>",
     ("drop_in_place$LT$user_side_flatmap..sided..Sided",), 0x5B1B100, 0x5B1B1E6),
    ("drop_in_place::<FlatMap<vec::IntoIter<(usize, &Book)>, Sided<..>, _>>",
     ("drop_in_place$LT$core..iter..adapters..flatten..FlatMap",), 0x5B0E280, 0x5B0E308),
]
# Listed by --control only: compiled from the same crate but not equal to the target (near miss, not registered).
NEAR = [
    ("<FlatMap<vec::IntoIter<(usize, &Book)>, Sided<..>, _> as Iterator>::next",
     ("flatten..FlatMap$LT$I$C$U$C$F$GT$$u20$as", "4next"), 0x5ACF660, 0x5ACF831),
]


def hit(name, pats):
    return all(p in name for p in pats)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def locations(paths):
    """Symbol name -> core::panic::Location {file, line, col} for every 24-byte data symbol whose first
    word is a relocation to the file text, over all objects (a Location may live in another CGU)."""
    from elftools.elf.elffile import ELFFile
    out = {}
    for path in paths:
        elf = ELFFile(open(path, "rb"))
        symtab = elf.get_section_by_name(".symtab")
        for sym in symtab.iter_symbols():
            if sym["st_size"] != 24 or not isinstance(sym["st_shndx"], int) or sym["st_info"]["type"] != "STT_OBJECT":
                continue
            ds = elf.get_section(sym["st_shndx"])
            rs = elf.get_section_by_name(".rela" + ds.name)
            lr = [r for r in (rs.iter_relocations() if rs else []) if r["r_offset"] == sym["st_value"]]
            if not ds.name.startswith(".data.rel.ro") or len(lr) != 1:
                continue
            fs = symtab.get_symbol(lr[0]["r_info_sym"])
            if not isinstance(fs["st_shndx"], int):
                continue
            fsec = elf.get_section(fs["st_shndx"])
            flen, line, col = struct.unpack_from("<QII", ds.data(), sym["st_value"] + 8)
            fat = fs["st_value"] + lr[0]["r_addend"]
            try:
                out[sym.name] = {"file": fsec.data()[fat:fat + flen].decode(), "line": line, "col": col}
            except UnicodeDecodeError:
                pass
        for ds in elf.iter_sections():
            rs = elf.get_section_by_name(".rela" + ds.name)
            if not ds.name.startswith(".data.rel.ro") or len(ds.data()) != 24 or not rs:
                continue
            lr = list(rs.iter_relocations())
            fs = symtab.get_symbol(lr[0]["r_info_sym"]) if len(lr) == 1 and lr[0]["r_offset"] == 0 else None
            if fs is None or not isinstance(fs["st_shndx"], int):
                continue
            fsec = elf.get_section(fs["st_shndx"])
            flen, line, col = struct.unpack_from("<QII", ds.data(), 8)
            fat = fs["st_value"] + lr[0]["r_addend"]
            try:
                out[ds.name] = {"file": fsec.data()[fat:fat + flen].decode(), "line": line, "col": col}
            except UnicodeDecodeError:
                pass
    return out


def objects(deps):
    from elftools.elf.elffile import ELFFile
    locs = locations(p for p in sorted(glob.glob(os.path.join(deps, "*.rcgu.o"))) if open(p, "rb").read(4) == b"\x7fELF")
    for path in sorted(glob.glob(os.path.join(deps, "*.rcgu.o"))):
        with open(path, "rb") as f:
            if f.read(4) != b"\x7fELF":
                continue
            f.seek(0)
            elf = ELFFile(f)
            symtab = elf.get_section_by_name(".symtab")
            for sec in elf.iter_sections():
                if not (sec.name.startswith(".text") and any(hit(sec.name, (f[1][0].split("17h")[0],) + f[1][1:]) for f in FUNCS + NEAR)):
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
                    elif name in locs:
                        rec["location"] = locs[name]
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
    reg = json.load(open(os.path.join(ROOT, "research/byte-windows.json")))
    for doc in [reg] + [json.load(open(os.path.join(ROOT, p))) for p in reg["shards"]]:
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
        elif "location" in r:
            loc, raw = r["location"], vread(data, secs, dest, 24)
            kind, ptr = got.get(dest, ("", None))
            flen, line, col = struct.unpack_from("<QII", raw, 8)
            text = vread(data, secs, ptr, flen) if kind == "rel" else None
            ok = text == loc["file"].encode() and (line, col) == (loc["line"], loc["col"])
            how = "Location %s:%d:%d (file pointer .rela.dyn RELATIVE)" % (loc["file"], line, col)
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
    ap.add_argument("--control", nargs=2, metavar=("NAME", "DEPS"))
    a = ap.parse_args()
    data = open(TARGET, "rb").read()
    if a.control:
        text = next(s for s in sections(data) if s["name"] == ".text")
        objs, parts = list(objects(a.control[1])), []
        for name, pat, start, end in FUNCS + NEAR:
            tgt = data[text["offset"] + start - text["address"]:text["offset"] + end - text["address"]]
            cands = [o for o in objs if hit(o[0], pat)]
            eq = sum(unmasked_equal(o[1], tgt, o[2]) for o in cands)
            parts.append("%#x %s/%d" % (start, sorted(len(o[1]) for o in cands), eq))
        print("control %s: %s" % (a.control[0], "; ".join(parts)))
        return 0
    if a.generate:
        found = select(a.generate, data)
        open(BIN, "wb").write(b"".join(f[1] for f in found))
        with open(OUT, "w") as f:
            json.dump({"target_sha256": sha(data), "records": build_records(found, data)}, f, indent=1, sort_keys=True)
            f.write("\n")
    doc, blob = json.load(open(OUT)), open(BIN, "rb").read()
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
    def facts(d):
        """Bytes, digests and relocation fields; binding results can change when other windows are registered."""
        return [{k: v for k, v in r.items() if k != "relocations_bound"} | {
            "relocations": [{k: v for k, v in x.items() if k not in ("bound", "resolution")} for x in r["relocations"]]}
            for r in d["records"]]
    same = facts(again) == facts(doc) and again["target_sha256"] == doc["target_sha256"]
    print("match.json reproduces:", same)
    return 0 if same and all(r["unmasked_equal"] for r in again["records"]) else 1


if __name__ == "__main__":
    sys.exit(main())
