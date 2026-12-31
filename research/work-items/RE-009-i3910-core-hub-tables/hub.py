"""RE-009 #3910. Trace the core hub constructor into its local formatter tables."""
import argparse
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = "research/work-items/RE-009-i3910-core-hub-tables"
INDEX = "research/data-windows.json"
SHARD = "research/data-windows/storage-core-hub-tables.json"
# Intervals that other packets registered first. They are replayed here and get no second window.
ELSEWHERE = {0x649daa0, 0x649dad0}
P = ROOT / "research/work-items/RE-009-node115-core-hub"
sys.path.insert(0, str(ROOT / "research/work-items/RE-009-i3910-checkpoint-property-data"))
import replay as props
from byte_progress import compare_data, digest, load_registry, require, unique_object
v = props.v
one = props.one


def compare(build):
    im = v.load_image()
    slots = im.relative()
    dyn = {s: (k, a) for s, k, a, _ in im.relocations()}
    _, frames = props.eh_frame_records(im.blob, im.sections)
    docs = json.loads((P / "records.json").read_bytes())
    rec = docs["records"][0]
    require(rec["start"] == 0x4e33ef0 and docs["target_sha256"] == v.SHA256, "hub identity")
    print("node115", v.SHA256)
    objs, funcs, external = [], {}, {}
    for path in sorted((build/"release/deps").glob("*rcgu.o")):
        if not any(tag in path.name for tag in (".hub_handles", ".core_hub.", ".hub_ownership-", ".anyhow-")):
            continue
        blob = path.read_bytes()
        if not blob.startswith(b"\x7fELF"):
            continue
        ob = v.Object(blob)
        objs.append(ob)
        for key, (name, _, _) in ob.functions.items():
            funcs.setdefault(name, []).append((ob, key))
        for label, sec, off in ob.labels:
            if sec and not off:
                external.setdefault(label, []).append((ob, sec))

    def function(ob, key, va):
        name, body, rel = ob.functions[key]
        row = one(q for q in frames if q["start"] == va)
        target = v.at(im, va, row["end"]-va)
        masks = [dict(offset=p, kind=kind, addend=add) for p, kind, add in rel]
        result = v.compare(body, target, masks)
        require(result["relocation_qualified"], "method bytes")
        return dict(start=hex(va), symbol=v.stable(name), raw=body.hex(), target=target.hex(),
                    fields=masks, raw_equal=result["raw_equal_bytes"], unwind=props.unwind(im, ob, key, row))

    o, s = one((o, s) for o in objs for s, (name, b, _) in o.functions.items()
               if "9build_hub17" in name and digest(b) == rec["source_body_sha256"])
    hub = function(o, s, rec["start"])
    require(hub["fields"] == rec["relocations"] and len(hub["fields"]) == 44, "hub fields")
    methods, windows, bindings, payload = [], [], [], bytearray()
    emitted = {}
    def emit(va, raw, label, dep=None, path=None, pointers=None):
        pointers = pointers or ({0: path} if path else {})
        if va in emitted:
            require(emitted[va] == (raw, pointers), "inconsistent sharing")
            return
        emitted[va] = raw, pointers
        rels = [dict(offset=i, width=8, kind=8, addend=a) for i, a in pointers.items()]
        actual = {s: val for s, val in dyn.items() if va-7 <= s < va+len(raw)}
        target = v.at(im, va, len(raw))
        require(actual == {va+i: (8, a) for i, a in pointers.items()} and
                all(slots[va+i] == a for i, a in pointers.items()), "dynamic pointer")
        require(compare_data(raw, target, rels, actual, va)["raw_equal"], "data comparison")
        try:
            compare_data(raw[:-1], target, rels, actual, va)
        except ValueError:
            pass
        else:
            raise ValueError("truncated data")
        for i in range(len(raw)):
            bad = bytearray(raw)
            bad[i] ^= 1
            try:
                stats = compare_data(bad, target, rels, actual, va)
            except ValueError:
                require(any(k <= i < k+8 for k in pointers), "mutation exception")
            else:
                require(not stats["raw_equal"], "data mutation")
        for j, field in enumerate(rels):
            moved = rels.copy()
            moved[j] = dict(field, addend=field["addend"]+1)
            for bad in [rels[:j]+rels[j+1:], moved]:
                try:
                    compare_data(raw, target, bad, actual, va)
                except ValueError:
                    continue
                raise ValueError("bad addend or missing slot")
        windows.append(dict(start=hex(va), size=len(raw), label=label,
                            section=".data.rel.ro" if pointers else ".rodata", dependency=dep,
                            source_offset=len(payload), sha256=digest(raw), relocations=rels))
        payload.extend(raw)

    for (off, k, add, (label, key, pos)), ref in zip(o.edges(s), rec["references"], strict=True):
        va = ref["destination"]
        require(off == ref["offset"] and rec["start"]+off+4+v.signed(bytes.fromhex(hub["target"]), off)
                == va, "reference")
        if ref["resolved"] not in ("table", "location", "literal"):
            continue
        require((k, add) == (2, -4), "RIP-relative data")
        owner, key = (o, key) if key else one(external[label])
        raw = owner.data[key][pos:]
        bindings.append([off, hex(va)])
        if ref["resolved"] == "table":
            if off == 183:
                require(key == shared, "duplicate writer table")
                continue
            if off == 124:
                shared = key
            pointers = {}
            for (j, ty, a, (sym, sec, idx)), entry in zip(owner.edges(key), ref["entries"], strict=True):
                target = entry["start"]
                require((j, ty, a, idx) == (entry["offset"], 1, 0, 0) and slots[va+j] == target,
                        "vtable slots")
                ob, child = (owner, sec) if sec else one(funcs[sym])
                methods.append(function(ob, child, target))
                pointers[j] = target
            require(raw == v.at(im, va, len(raw)), "table shape")
            if off in (124, 675, 719):
                title, dep = {124: ("String as fmt::Write", "rust-alloc"),
                              675: ("fmt::Error as Debug", "rust-core"),
                              719: ("anyhow::Error as Debug", "vendored-crates")}[off]
                emit(va, raw, "Core hub "+title, dep, pointers=pointers)
        elif ref["resolved"] == "location":
            n, line, col = struct.unpack_from("<QII", raw, 8)
            i, t, a, (_, path, start) = one(owner.edges(key))
            require((i, t) == (0, 1), "Location reference")
            name = owner.data[path][start+a:start+a+n]
            if off == 726:
                require((name, line, col) == (b"probe.rs", 74, 24) and
                        im.location(va, slots) == ("db/src/db_hub.rs", 25, 38), "negative control")
                print("excluded probe.rs 74:24 vs db/src/db_hub.rs 25:38")
                continue
            require(name == v.at(im, slots[va], n) and raw == v.at(im, va, 24), "location path")
            if off == 682:
                emit(va, raw, "Core hub String formatting Location", "rust-alloc", path=slots[va])
        else:
            text = bytes.fromhex(ref["hex"])
            require(raw.startswith(text) and v.at(im, va, len(text)) == text, "format literal")
            if off in (668, 712):
                require(len(raw) == len(text), "literal extent")
                emit(va, raw, "Core hub "+raw.decode(), "rust-core" if off == 712 else "rust-alloc")
    require(len(windows) == 6 and len(payload) == 234 and len(methods) == 11, "table count")
    require(len({m["start"] for m in methods}) == 11, "duplicate method")
    print("rejected data flips", len(payload), "truncations", len(windows),
          "missing and shifted slots", sum(len(w["relocations"]) for w in windows))
    print("methods", len(methods), "raw equal", sum(d["raw_equal"] for d in methods),
          "bytes", sum(len(d["raw"])//2 for d in methods))
    print("hub", hub["raw_equal"], "of", len(hub["raw"])//2, "LSDA", len(hub["unwind"]["lsda_hex"])//2)
    print("windows", len(windows), "bytes", len(payload), digest(payload))
    return dict(target_sha256=v.SHA256, hub=hub, windows=windows, methods=methods, bindings=bindings), payload


# Storage adaptation of RE-005-node115-serialization-fork-cgu-data/register.py.
def register(doc, blob, write):
    rows = []
    for i, w in enumerate(doc["windows"]):
        start = int(w["start"], 16)
        body = blob[w["source_offset"]:w["source_offset"] + w["size"]]
        row = dict(id=f"node115-storage-core-hub-{start:x}", target="node115", component="storage")
        if w["dependency"]:
            row["dependency"] = w["dependency"]
        row.update(label=w["label"], section=w["section"], address=start, size=w["size"],
                   target_body_sha256=w["sha256"],
                   source=dict(path=REL + "/data.bin", encoding="binary", offset=w["source_offset"],
                               length=w["size"], body_sha256=digest(body)),
                   source_kind="rustc 1.95.0 Core hub ThinLTO objects with verified RELATIVE slots",
                   boundary_basis="Object section bounds plus Rust references from the 949-byte hub constructor",
                   evidence=REL + "/windows.json",
                   relocations=dict(path=REL + "/windows.json", pointer=["windows", i, "relocations"])
                   if w["relocations"] else None)
        rows.append(row)
    rows = [r for r in rows if r["address"] not in ELSEWHERE]
    shard = dict(schema_version=1, windows=[], data_windows=rows)
    index = json.loads((ROOT / INDEX).read_bytes(), object_pairs_hook=unique_object)
    require(index["targets"]["node115"]["sha256"] == v.SHA256, "target identity")
    payloads = {"windows.json": (json.dumps(doc, indent=1, sort_keys=True)+"\n").encode(), "data.bin": bytes(blob)}
    if write:
        for w in load_registry(ROOT, INDEX)["data_windows"]:
            if w["evidence"] != REL + "/windows.json":
                require(all(w["address"]+w["size"] <= r["address"] or
                            r["address"]+r["size"] <= w["address"] for r in rows), "registered interval")
        for name, content in payloads.items():
            (HERE / name).write_bytes(content)
            index["evidence_sha256"][REL + "/" + name] = digest(content)
        (ROOT / SHARD).write_text(json.dumps(shard, separators=(",", ":"), sort_keys=True) + "\n")
        if SHARD not in index["shards"]:
            index["shards"].append(SHARD)
        (ROOT / INDEX).write_text(json.dumps(index, indent=2, sort_keys=True) + "\n")
    for name, content in payloads.items():
        require((HERE / name).read_bytes() == content and
                index["evidence_sha256"][REL + "/" + name] == digest(content), name)
    require(SHARD in index["shards"] and load_registry(ROOT, SHARD) == shard, "shard replay")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    register(*compare(args.build), args.register)
