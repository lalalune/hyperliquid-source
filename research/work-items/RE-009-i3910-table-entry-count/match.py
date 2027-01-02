#!/usr/bin/env python3
"""Relocation-qualified match of the five tracker-entry initialisers with node #115.

--write BUILD   write rebuilt.bin and match.json from a build.sh output directory.
--check BUILD   check a fresh build against rebuilt.bin and match.json, then run the controls.
(no option)     recheck the stored records against the target.

The binder is the one of RE-009-node115-db-table-delete: bytes outside relocation fields must equal
the target, and every field is resolved in the target and compared with the window, import, constant
or record named here. rebuilt.bin holds the objects as compiled. Static analysis only. MIT.
"""
import argparse, importlib.util, json, os, sys

def _strict_object_pairs_265_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location(
    "table_delete_match", os.path.join(HERE, "../RE-009-node115-db-table-delete/match.py"))
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
BIN, OUT = os.path.join(HERE, "rebuilt.bin"), os.path.join(HERE, "match.json")
ENTRY = "5entry22Entry$LT$K$C$V$C$A$GT$14or_insert_with17h"
# build directory, name, start, end
FUNCS = [
    ("evm", "storage slot key", 0x3704210, 0x3704873),
    ("evm", "32-byte key (contract table)", 0x3704880, 0x3704E73),
    ("evm", "address key", 0x3704E80, 0x3705487),
    ("hub", "32-byte key, hub table, first instance", 0x51EB7F0, 0x51EBD8E),
    ("hub", "32-byte key, hub table, second instance", 0x51EBD90, 0x51EC32E),
]
CONTROLS = ["ctl_threshold", "ctl_order"]
# symbol fragment -> registered window that must start at the destination
COMMON = {
    "Timespec3now": "node115-std-5c842e0",
    "Timespec12sub_timespec": "node115-std-5c84210",
    "futexNtB5_4Once4call": "node115-std-5c87d50",
    "option13unwrap_failed": "node115-std-1680c10",
    "panicking16panic_in_cleanup": "node115-std-1680cab",
    "panicking5panic": "node115-std-1680e60",
    "handle_alloc_error": "node115-reserve-failure-141e251",
    "_rjem_malloc": "node115-native-w3-tls-0315",
    "_rjem_sdallocx": "node115-native-w3-tls-0320",
    "rocksdb_create_iterator": "node115-vendor-5d34520",
    "rocksdb_iter_destroy": "node115-rocksdb-link-5d347e0",
    "rocksdb_iter_valid": "node115-rocksdb-link-5d34810",
    "rocksdb_iter_seek": "node115-vendor-5d34840",
    "rocksdb_iter_next": "node115-rocksdb-link-5d348e0",
    "rocksdb_iter_key": "node115-rocksdb-link-5d34900",
    "rocksdb_readoptions_create": "node115-vendor-5d34c90",
    "rocksdb_readoptions_destroy": "node115-vendor-5d34d20",
    # core assertion text, LazyLock closure vtable, once.rs location
    "anon.8dd8233bfe9081301284148d93ecbe5f.2": "node115-i11363-dobj-w1-4585c0",
    "anon.12fc1b83d0547279af1baf47ce5aff37.0": "node115-storage-relro-63fe250",
    "anon.12fc1b83d0547279af1baf47ce5aff37.2": "node115-storage-relro-63fe278",
}
EVM = {
    "Concat$LT$T$GT$$GT$6concat": "node115-sysroot-storage-checkpoint-hash-3d9e820",
    "Vec$LT$u8$GT$$u3b$$u20$2$u5d$": "node115-fde-twin-3d54580",
    "DBRawIteratorWithThreadMode": "node115-fde-deptwin-36d4280",
    "db_options..ReadOptions": "node115-upper-twin-46eccb0",
    # rocksdb db_iterator.rs 109:51 and alloc btree/node.rs 670:9
    "anon.a2566f97e5b457a6203886570878256d.3": "node115-storage-rocks-site-64938a8",
    "anon.8dd8233bfe9081301284148d93ecbe5f.4": "node115-i11363-dobj-w1-6465080",
}
HUB = {
    "7row_key": "node115-fp-i3910-storage-prefix-h256-empty-57c4870",
    "10row_prefix": "node115-storage-table-b256-key-57c4710",
    "16insert_recursing": "node115-rsc-4c439f0",
    "DBRawIteratorWithThreadMode": "node115-upper-twin-51b9af0",
    "db_options..ReadOptions": "node115-upper-twin-4e50f70",
    "anon.a2566f97e5b457a6203886570878256d.3": "node115-storage-rocks-site-649e8d0",
    "anon.8dd8233bfe9081301284148d93ecbe5f.4": "node115-i11363-dobj-w1-649a4b0",
}
PER = {
    0x3704210: dict(EVM, **{"10row_prefix": "node115-evm-table-slot-key-3d47d20",
                            "16insert_recursing": "node115-rsc-34c7610"}),
    0x3704880: dict(EVM, **{"10row_prefix": "node115-evm-table-b256-key-3d47ec0",
                            "16insert_recursing": "node115-rsc-34d9510"}),
    0x3704E80: dict(EVM, **{"10row_prefix": "node115-evm-table-address-key-3d48020",
                            "16insert_recursing": "node115-rsc-34d3040"}),
    0x51EB7F0: HUB,
    0x51EBD90: HUB,
}
# Startup cell read by the slow path. It has no window; the address is an observation.
STARTUP = 0x64F01C0

def rows(build, which, data):
    base.FUNCS = [("", ENTRY, 0, 0)]
    objs = list(base.objects(os.path.join(build, which)))
    if len(objs) != 3:
        raise SystemExit("%s: %d entry instances" % (which, len(objs)))
    return objs


def target(data, start, end):
    text = next(s for s in base.sections(data) if s["name"] == ".text")
    at = text["offset"] + start - text["address"]
    return data[at:at + end - start]


def select(build, data):
    out = []
    for which, name, start, end in FUNCS:
        tgt = target(data, start, end)
        hits = [o for o in rows(build, which, data) if base.unmasked_equal(o[1], tgt, o[2])]
        if len(hits) != 1:
            raise SystemExit("%s: %d matches" % (name, len(hits)))
        out.append(hits[0])
    return out


def window_starts():
    out = {}
    for index in ("research/byte-windows.json", "research/data-windows.json"):
        reg = json.load(open(os.path.join(base.ROOT, index)), object_pairs_hook=_strict_object_pairs_265_0004)
        for doc in [reg] + [json.load(open(os.path.join(base.ROOT, p)), object_pairs_hook=_strict_object_pairs_265_0004) for p in reg["shards"]]:
            for w in doc.get("windows", []):
                if w.get("target") == "node115":
                    out[w["id"]] = w["start"]
            for w in doc.get("data_windows", []):
                out[w["id"]] = w["address"]
    return out


def bind(maps, starts, data, start, tgt, rels):
    base.EXPECT, base.FUNCS = {}, []
    out = base.bind(data, maps, {}, start, tgt, rels)
    want = dict(COMMON, **PER[start])
    for r in out:
        if r["bound"]:
            continue
        dest = int(r["destination"], 16)
        if r["type"] == 9:
            kind, dest = maps[1].get(dest, ("", None))
            assert kind == "rel", r
        hits = [v for k, v in want.items() if k in r["symbol"]]
        if r["symbol"].split("17h")[0].endswith("table7STARTUP"):
            r["resolution"] = "startup cell, no window" if dest == STARTUP else "WRONG, reaches %#x" % dest
        elif len(hits) == 1 and starts[hits[0]] == dest:
            r.update(bound=True, resolution="registered window " + hits[0])
        else:
            raise SystemExit("%#x +%#x %s reaches %#x, expected %s" % (start, r["offset"], r["symbol"], dest, hits))
        if r["type"] == 9:
            r["resolution"] = ".rela.dyn RELATIVE to " + r["resolution"]
    return out


def records(found, data):
    maps, starts, recs, pos = base.target_maps(data), window_starts(), [], 0
    for (which, name, start, end), (_, body, rels) in zip(FUNCS, found):
        tgt = target(data, start, end)
        rels = bind(maps, starts, data, start, tgt, rels)
        for r in rels:
            r["symbol"] = base.stable(r["symbol"])
        recs.append({
            "name": name, "build": which, "start": start, "end": end, "bytes": end - start,
            "source_offset": pos, "source_body_sha256": base.sha(body), "target_body_sha256": base.sha(tgt),
            "raw_equal_bytes": sum(a == b for a, b in zip(body, tgt)), "masked_bytes": 4 * len(rels),
            "unmasked_equal": base.unmasked_equal(body, tgt, rels),
            "relocations_bound": sum(r["bound"] for r in rels), "relocations": rels})
        pos += len(body)
    return recs


def controls(build, data):
    for name in CONTROLS:
        res = []
        for which, _, start, end in FUNCS[:3]:
            tgt, best = target(data, start, end), None
            for _, body, rels in rows(build, name, data):
                if len(body) == len(tgt):
                    masked = {i for r in rels for i in range(r["offset"], r["offset"] + 4)}
                    d = [i for i in range(len(body)) if i not in masked and body[i] != tgt[i]]
                    best = d if best is None or len(d) < len(best) else best
            if best == []:
                raise SystemExit("control %s matches" % name)
            res.append("other length" if best is None else
                       "%d bytes differ, first at +%#x" % (len(best), best[0]))
        print(name, "; ".join(res))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write")
    ap.add_argument("--check")
    a = ap.parse_args()
    data = open(base.TARGET, "rb").read()
    build = a.write or a.check
    found = select(build, data) if build else None
    if a.write:
        open(BIN, "wb").write(b"".join(f[1] for f in found))
        with open(OUT, "w") as f:
            json.dump({"target_sha256": base.sha(data), "records": records(found, data)}, f, indent=1)
            f.write("\n")
    doc, blob = json.load(open(OUT), object_pairs_hook=_strict_object_pairs_265_0004), open(BIN, "rb").read()
    assert doc["target_sha256"] == base.sha(data)
    if found:
        assert json.loads(json.dumps(records(found, data)), object_pairs_hook=_strict_object_pairs_265_0004) == doc["records"], "fresh build differs"
        assert b"".join(f[1] for f in found) == blob
    for r in doc["records"]:
        body = blob[r["source_offset"]:][:r["bytes"]]
        tgt = target(data, r["start"], r["end"])
        assert base.sha(body) == r["source_body_sha256"] and base.sha(tgt) == r["target_body_sha256"]
        assert base.unmasked_equal(body, tgt, r["relocations"]), r["name"]
        bad = bytearray(body)
        bad[0] ^= 1
        assert not base.unmasked_equal(bad, tgt, r["relocations"])
        print("%#x %4d B raw %4d, outside fields %4d/%4d, relocations bound %d/%d  %s" % (
            r["start"], r["bytes"], r["raw_equal_bytes"], r["bytes"] - r["masked_bytes"],
            r["bytes"] - r["masked_bytes"], r["relocations_bound"], len(r["relocations"]), r["name"]))
    if build:
        controls(build, data)


if __name__ == "__main__":
    main()
