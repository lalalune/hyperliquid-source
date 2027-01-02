#!/usr/bin/env python3
"""Relocation-qualified comparison of the rebuilt base::fu::tmp_path with node 115.

--generate DEPS  read the rebuilt objects (build.sh output), write rebuilt.bin and match.json.
--object DEPS    check that fresh build objects equal rebuilt.bin and the match.json relocations.
--verify         recheck match.json and rebuilt.bin against the target without any build.

tmp_path has the target length but is NOT equal outside relocation fields: the bytes that differ are
listed per record (unmasked_diff_offsets). ensure_dirs is a control: its window is already registered
by another packet and it must be equal outside relocations. Each relocation destination in the target
is read and checked as in RE-009-node115-file-utils. rebuilt.bin holds the objects as compiled; no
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
CLOSURE = "10read_typed28_$u7b$$u7b$closure$u7d$$u7d$17h"
# name, section pattern, start, end
FUNCS = [
    ("tmp_path", "base2fu8tmp_path17h", 0x1502F90, 0x1503323),
    ("ensure_dirs (control, already registered)", "base2fu11ensure_dirs17h", 0x15020F0, 0x15021C2),
]
# symbol fragment -> window that must start at the destination
EXPECT = {
    "10Components7as_path": "node115-std-5c8e8c0",
    "4core3str8converts9from_utf8": "node115-std-16815e0",
    "10DirBuilder7__create": "node115-thinlto-5c8f4c0",
    "11ensure_dirs28_$u7b$$u7b$closure": "node115-fp-foundation-record-writer-1500b90",
    "core..fmt..Display$GT$3fmt17h482d745cf1c85568": "node115-sysroot-storage-shard-15ebba0",
    "LimitedDisplay$LT$T$GT$$u20$as$u20$core..fmt..Display": "node115-fp-foundation-bucket-limited_display",
    "5alloc6stringNtB5_6StringNtNtCsgEmfK2I1SDS_4core3fmt7Display3fmt": "node115-foundation-restart-14fcb40",
    "drop_in_place$LT$std..io..error..Error$GT$": "node115-w20-unattributed-a-150c590",
    "anyhow..Error$GT$3msg17h": "node115-foundation-anyhow-14cbdd0",
    "collect..FromIterator$LT$T$GT$$GT$9from_iter": "node115-end-height-helper-15b57a0",
    "deserialize_newtype_struct": "node115-alt-decode4-14a02d0",
    "for$u20$anyhow..Error$GT$4from17h": "node115-vendored-crates-storage-restore-copy-14cca10",
    "drop_in_place$LT$rmp_serde..decode..Error$GT$": "node115-rmp-error-150c670",
    "drop_in_place$LT$serde_json..error..Error$GT$": "node115-json-error-cleanups-150c700",
    "9__private10format_err17h": "node115-foundation-record-writer-150d950",
    "rmp_serde..decode..Error$u20$as$u20$core..fmt..Display": "node115-vendored-crates-storage-errors-5c3ee30",
    "serde_json..error..Error$u20$as$u20$core..fmt..Display": "node115-vendor-5c54b60",
    "3std2io5errorNtB5_5ErrorNtNtCsgEmfK2I1SDS_4core3fmt7Display3fmt": "node115-thinlto-5ca84b0",
    "DoubleEndedIterator9next_back": "node115-std-5cab560",
    "CStr19from_bytes_with_nul": "node115-std-167e030",
    "run_with_cstr_allocating": "node115-thinlto-5c78ed0",
    "_rjem_sdallocx": "node115-native-w3-tls-0320",
    "futexNtB5_4Once4call": "node115-std-5c87d50",
    "panic_in_cleanup": "node115-std-1680cab",
    "3std2fs14read_to_string5inner": "node115-thinlto-5ca4940",
    "3std2fs4read5inner": "node115-thinlto-5ca4d50",
    "5alloc3fmt6format12format_inner": "node115-thinlto-141e3a0",
    "4base2fu12expand_tilde": "node115-foundation-tilde-expander-1500c10",
    "4base2fu6is_dir": "node115-fp-storage-hub-1500a60",
    "4base2fu7is_file": "node115-fp-storage-checkpoint-1500d20",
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


def diff_offsets(body, tgt, rels):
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
    want, out = set(EXPECT.values()), {}
    reg = json.load(open(os.path.join(ROOT, "research/byte-windows.json")), object_pairs_hook=_strict_object_pairs_266_0034)
    for doc in [reg] + [json.load(open(os.path.join(ROOT, p)), object_pairs_hook=_strict_object_pairs_266_0034) for p in reg["shards"]]:
        for w in doc["windows"]:
            if w["id"] in want and w.get("target") == "node115":
                out[w["id"]] = w["start"]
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
        wid = next((v for k, v in EXPECT.items() if k in sym), None)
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
            ok, how = starts.get(wid) == final, how + "registered window " + wid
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
            "unmasked_diff_offsets": diff_offsets(body, tgt, rels),
            "relocations_bound": sum(r["bound"] for r in rels), "relocations": rels})
        pos += len(body)
    return recs


def select(deps, data):
    text = next(s for s in sections(data) if s["name"] == ".text")
    objs, found = list(objects(deps)), []
    for name, pat, start, end in FUNCS:
        tgt = data[text["offset"] + start - text["address"]:text["offset"] + end - text["address"]]
        cands = [o for o in objs if pat in o[0]]
        hits = [o for o in cands if unmasked_equal(o[1], tgt, o[2])]
        if not hits and name == "tmp_path":
            hits = [o for o in cands if len(o[1]) == len(tgt)]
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
        print("%s %#x..%#x: %d B, raw equal %d, masked %d, equal outside relocations %s, relocations bound %d/%d" % (
            r["name"], r["start"], r["end"], r["bytes"], r["raw_equal_bytes"], r["masked_bytes"],
            r["unmasked_equal"], r["relocations_bound"], len(r["relocations"])))
        for x in r["relocations"]:
            if not x["bound"]:
                print("  UNBOUND +%#x %s -> %s %s" % (x["offset"], x["symbol"][-60:], x["destination"], x["resolution"]))
    print("match.json reproduces:", again == doc)
    tp, ctl = again["records"]
    print("tmp_path same length as target: %s, bytes differing outside relocations: %d" % (
        tp["bytes"] == tp["end"] - tp["start"], len(tp["unmasked_diff_offsets"])))
    return 0 if again == doc and ctl["unmasked_equal"] and not tp["unmasked_equal"] else 1


if __name__ == "__main__":
    sys.exit(main())
