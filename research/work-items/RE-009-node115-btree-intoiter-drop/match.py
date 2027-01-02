#!/usr/bin/env python3
"""Relocation-qualified comparison of a rebuilt <btree_map::IntoIter<u64, Vec<Row>> as Drop>::drop with node 115.

--generate OUT  read the build.sh objects in OUT, write rebuilt.bin and match.json.
--object OUT    check that fresh build objects equal rebuilt.bin and the match.json relocations.
--verify        recheck match.json and rebuilt.bin against the target without any build.

The rebuild has the target length but is NOT equal outside relocation fields: the differing bytes are
listed in unmasked_diff_offsets. rebuilt.bin holds the object bytes as compiled; no field is filled from
the target. The rebuild calls the unprefixed sdallocx; node 115 links prefixed jemalloc (_rjem_sdallocx),
so the GOT slot (an R_X86_64_RELATIVE row) is bound to the registered _rjem_sdallocx window. Static analysis only. MIT.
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
NAME, PAT, START, END = "btree IntoIter<u64, Vec<Row>> Drop::drop", "btree..map..IntoIter", 0x24842D0, 0x248444B
DYING_NEXT = ("10dying_next17h", "node115-rust-vendor-w5-rust-alloc-2441210")
GOT_WINDOW = {"sdallocx": ("_rjem_sdallocx", "node115-native-w3-tls-0320")}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def objects(out):
    from elftools.elf.elffile import ELFFile
    for path in sorted(glob.glob(os.path.join(out, "main.lib.lib.*.rcgu.o.rcgu.o"))):
        with open(path, "rb") as f:
            elf = ELFFile(f)
            symtab = elf.get_section_by_name(".symtab")
            for sec in elf.iter_sections():
                if not (sec.name.startswith(".text.") and PAT in sec.name and "Drop" in sec.name
                        and "DropGuard" not in sec.name):
                    continue
                rels, rs = [], elf.get_section_by_name(".rela" + sec.name)
                for r in (rs.iter_relocations() if rs else []):
                    sym = symtab.get_symbol(r["r_info_sym"])
                    rels.append({"offset": r["r_offset"], "type": r["r_info_type"], "addend": r["r_addend"],
                                 "symbol": sym.name})
                yield sec.name, sec.data(), sorted(rels, key=lambda r: r["offset"])


def stable(name):
    return name.split("17h")[0].split(".llvm.")[0]


def masked(rels):
    return {i for r in rels for i in range(r["offset"], r["offset"] + 4)}


def diff_offsets(body, tgt, rels):
    m = masked(rels)
    return [i for i, (a, b) in enumerate(zip(body, tgt)) if i not in m and a != b]


def got_names(data):
    secs = {s["name"]: s for s in sections(data)}
    rd = secs[".rela.dyn"]
    out = {}
    for pos in range(rd["offset"], rd["offset"] + rd["size"], 24):
        o, info, add = struct.unpack_from("<QQq", data, pos)
        if info & 0xFFFFFFFF == 8:
            out[o] = add
    return secs, out


def window_start(wid):
    reg = json.load(open(os.path.join(ROOT, "research/byte-windows.json")), object_pairs_hook=_strict_object_pairs_266_0034)
    for doc in [reg] + [json.load(open(os.path.join(ROOT, p)), object_pairs_hook=_strict_object_pairs_266_0034) for p in reg["shards"]]:
        for w in doc["windows"]:
            if w["id"] == wid and w.get("target") == "node115":
                return w["start"]
    return None


def record(sec, body, rels, data):
    secs, got = got_names(data)
    text = secs[".text"]
    tgt = data[text["offset"] + START - text["address"]:text["offset"] + END - text["address"]]
    out = []
    for r in rels:
        field = struct.unpack_from("<i", tgt, r["offset"])[0]
        dest = START + r["offset"] + 4 + field
        sym = r["symbol"]
        if DYING_NEXT[0] in sym:
            ok = window_start(DYING_NEXT[1]) == dest
            how = "registered window " + DYING_NEXT[1]
        elif sym in GOT_WINDOW:
            name, wid = GOT_WINDOW[sym]
            val = got.get(dest)
            ok = val is not None and window_start(wid) == val
            how = "GOT %s .rela.dyn RELATIVE to %s, registered window %s (%s)" % (hex(dest), hex(val or 0), wid, name)
        else:
            ok, how = False, "unbound: no expectation for this symbol"
        out.append(dict(r, destination=hex(dest), bound=ok, resolution=how))
    diffs = diff_offsets(body, tgt, rels)
    return {"name": NAME, "section": stable(sec), "start": START, "end": END, "bytes": len(body),
            "source_offset": 0, "source_body_sha256": sha(body), "target_body_sha256": sha(tgt),
            "raw_equal_bytes": sum(a == b for a, b in zip(body, tgt)), "masked_bytes": 4 * len(rels),
            "unmasked_equal": len(body) == len(tgt) and not diffs, "unmasked_diff_offsets": diffs,
            "unmasked_diff": [{"offset": i, "target": tgt[i], "rebuilt": body[i]} for i in diffs],
            "relocations_bound": sum(x["bound"] for x in out), "relocations": out}


def select(out):
    hits = list(objects(out))
    if len(hits) != 1:
        raise SystemExit("expected one defined IntoIter Drop::drop, found %d" % len(hits))
    return hits[0]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate")
    ap.add_argument("--object")
    ap.add_argument("--verify", action="store_true")
    a = ap.parse_args()
    data = open(TARGET, "rb").read()
    if a.generate:
        sec, body, rels = select(a.generate)
        open(BIN, "wb").write(body)
        with open(OUT, "w") as f:
            json.dump({"target_sha256": sha(data), "records": [record(sec, body, rels, data)]}, f, indent=1)
            f.write("\n")
    doc, blob = json.load(open(OUT), object_pairs_hook=_strict_object_pairs_266_0034), open(BIN, "rb").read()
    rec = doc["records"][0]
    if a.object:
        sec, body, rels = select(a.object)
        key = lambda rs: [(r["offset"], r["type"], r["addend"], stable(r["symbol"])) for r in rs]
        same = body == blob and key(rels) == key(rec["relocations"])
        print("object: %d B, equals rebuilt.bin and named relocations: %s" % (len(body), same))
        if not same:
            return 1
    drop = ("destination", "bound", "resolution")
    rels = [{k: v for k, v in x.items() if k not in drop} for x in rec["relocations"]]
    again = {"target_sha256": sha(data), "records": [record(rec["section"], blob, rels, data)]}
    r = again["records"][0]
    print("%s %#x..%#x: %d B (target %d), raw equal %d, masked %d, equal outside relocations %s, relocations bound %d/%d" % (
        r["name"], r["start"], r["end"], r["bytes"], r["end"] - r["start"], r["raw_equal_bytes"], r["masked_bytes"],
        r["unmasked_equal"], r["relocations_bound"], len(r["relocations"])))
    for d in r["unmasked_diff"]:
        print("  differs +%#x: target %02x rebuilt %02x" % (d["offset"], d["target"], d["rebuilt"]))
    print("target sha256 ok:", again["target_sha256"] == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
    print("match.json reproduces:", again == doc)
    print("bytes differing outside relocations: %d" % len(r["unmasked_diff_offsets"]))
    return 0 if again == doc and r["relocations_bound"] == len(r["relocations"]) else 1


if __name__ == "__main__":
    sys.exit(main())
