"""Recover #115 external Rust dependency references from post-LTO objects."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
PACKETS = HERE.parent
ROOT = PACKETS.parents[1]
S = runpy.run_path(str(PACKETS / "RE-002-node115-sysroot-imports-link/rebuild.py"))
B, V, U, C, digest, require, encode = (S[k] for k in ("B", "V", "U", "C", "digest", "require", "encode"))
TARGET = S["TARGET"]
BASE = "501ba1f3b268e61a3487461018485b858ad19c9a0345588bd7c3bbbb3267e2c4"
WAVES = ("std-vendor", "wave2", "wave3", "wave4", "wave5")
# Reserved before linking for independent whole-function placements.
RESERVED = {
    0x143d5f0, 0x14536c0, 0x1475110, 0x2b14e60, 0x2b15f60, 0x2e8dd70, 0x2f19c10,
    0x3ec3e60, 0x3ec4180, 0x4ef7a20, 0x4ef7e50, 0x5a90520, 0x5bdef30, 0x5bdf020,
    0x5be0cb0, 0x5be12a0, 0x5be16e0, 0x5be2350, 0x5be4500, 0x5be4680, 0x5be4ac0,
    0x5be5440, 0x5be54c0, 0x5be7f90, 0x5c06630, 0x5c06830,
}


def corpus(registry):
    data = registry.read_bytes()
    require(digest(data) == BASE, "registration snapshot")
    active = {w["start"]: w for w in json.loads(data)["windows"] if w["target"] == "node115"}
    rows, ids, witnesses, excluded, inputs = [], {}, {}, [], {}
    blob = bytearray()
    for tag in WAVES:
        p = PACKETS / ("RE-002-node115-thinlto-" + tag + "-census")
        meta = (p / "census.json").read_bytes()
        bodies = (p / "bodies.bin").read_bytes()
        inputs[tag] = [digest(meta), digest(bodies)]
        doc = json.loads(meta)
        require(doc["target"]["sha256"] == TARGET, "census target")
        for j, row in enumerate(doc["records"]):
            i = len(rows)
            va = row["start"]
            w = active[va]
            require(row["end"] == w["end"] and row["target_body_sha256"] == w["target_body_sha256"],
                    "original range")
            rows.append(dict(row, wave=tag, index=j, source_offset=len(blob) + row["source_offset"]))
            if w["source"]["body_sha256"] == w["target_body_sha256"]:
                witnesses[i] = w
            elif va in RESERVED or w["evidence"] != str(p.relative_to(ROOT) / "census.json"):
                excluded.append(w["id"])
            else:
                require(w["source"]["body_sha256"] == row["source_body_sha256"] and
                        w["relocations"]["pointer"] == ["records", j, "relocations"], "prior input")
                ids[i] = w["id"]
        blob.extend(bodies)
    require(len({r["start"] for r in rows}) == 3423 == len(rows), "input partition")
    require((len(ids), len(witnesses), len(excluded)) == (1773, 1621, 29), "selection")
    return rows, blob, ids, witnesses, excluded, inputs


original = S["original"]


def extract(root, rows, blob):
    """Obtain the undefined NOTYPE symbol of each external rel32. No node input."""
    groups = defaultdict(list)
    for i, row in enumerate(rows):
        groups[row["cgu"]].append((i, row))
    objects, fields = [], {}
    for path, group in sorted(groups.items()):
        data = (root / path).read_bytes()
        obj = V["Obj"]("thin", path, data)
        by_name = defaultdict(list)
        for s in obj.syms:
            if s["type"] == 2 and s["shndx"] in obj.func_of:
                by_name[s["name"]].append(s)
        members = []
        for i, row in group:
            sym, = by_name[row["symbol"]]
            sh = sym["shndx"]
            raw = original(row, blob)
            require(sym["value"] == 0 and sym["size"] == len(raw) and obj.section(sh) == raw,
                    "whole compiler function")
            entries = obj.rel.get(sh, [])
            relocations = sorted(row["relocations"], key=lambda f: f["offset"])
            require([(a, k, d) for a, k, _, d in entries] ==
                    [(f["offset"], f["kind"], f["addend"]) for f in relocations],
                    "compiler relocation geometry")
            external = []
            for at, kind, index, addend in entries:
                s = obj.syms[index]
                if kind not in (4, 9) or s["type"] or s["shndx"] or s["value"] or not s["name"]:
                    continue
                require(addend in (-4, -5) and raw[at:at+4] == bytes(4), "unexpected input field")
                external.append([at, kind, s["name"], addend])
            fields[i] = external
            members.append(dict(record=i, section=sh, external=external))
        objects.append(dict(object=path, sha256=digest(data), members=members))
    return objects, fields


def anchors(node, deps, cc, names, measured):
    fixed, proof, _, frames, _, read = B["anchors"](node, deps, cc)
    std, thin = [json.loads((U[k] / "census.json").read_bytes()) for k in ("STD", "THIN")]
    resolver = U["Resolver"](node, U["anchor_table"](std, thin), read, fixed["_Unwind_Resume"])
    bound, ambiguous = {}, []
    for k, name in sorted(names):
        if name in fixed and k == (4 if name == "_Unwind_Resume" else 9):
            options = [fixed[name]]
        elif name in resolver.anchors and resolver.anchors[name][1]["start"] not in measured:
            va = resolver.verify_anchor(name)
            options = resolver.slots[va] if k == 9 else [va]
        elif k == 9:
            options = resolver.slots.get(name, [])
        else:
            options = []
        if len(options) == 1:
            bound[k, name] = options[0]
        else:
            ambiguous.append([k, name, list(options)])
    proof["outside"] = resolver.used
    for table in [proof["sysroot"], proof["outside"]]:
        require(all(v["va"] not in measured for v in table.values()), "overlapping reference")
    require(not measured.intersection(proof["allocator"].values()) and
            not measured.intersection(item["va"] for item in proof["oom"]), "overlapping wrapper")
    proof["bindings"] = [[k, n, v] for (k, n), v in bound.items()]
    proof["unresolved"] = ambiguous
    return bound, frames, read, proof, {va for slots in resolver.slots.values() for va in slots}


def pair_slots(witnesses, external, keys, bindings, read, frames, proof, got):
    """Read slots only from previously linked peers with matching full FDEs."""
    support = defaultdict(lambda: defaultdict(list))
    for i, w in witnesses.items():
        va = w["start"]
        source = w["source"]
        require(frames[va] == w["end"] and source["encoding"] == "binary", "peer range")
        with (ROOT / source["path"]).open("rb") as file:
            file.seek(source["offset"])
            code = file.read(w["end"] - va)
        require(digest(code) == source["body_sha256"] and code == read(w), "peer bytes")
        for at, kind, name, addend in external[i]:
            key = kind, name
            if key in bindings or key not in keys or kind != 9 or not name.startswith("_R"):
                continue
            slot = struct.unpack_from("<i", code, at)[0] + va + at - addend
            support[key][slot].append([i, at])
    peers = []
    for key, options in sorted(support.items()):
        if len(options) != 1:
            continue
        (slot, refs), = options.items()
        if len({i for i, _ in refs}) < 2:
            continue
        require(slot in got and slot % 8 == 0, "missing dynamic GOT entry")
        bindings[key] = slot
        peers.append(dict(name=key[1], slot=slot, refs=refs))
    proof["peers"] = peers
    proof["bindings"] = [[k, n, v] for (k, n), v in bindings.items()]
    proof["unresolved"] = [r for r in proof["unresolved"] if tuple(r[:2]) not in bindings]


def prepare(rows, blob, ids, external, bindings):
    # Finish every placement before reading any caller comparison bytes.
    for i, name in ids.items():
        row = rows[i]
        va = row["start"]
        raw = original(row, blob)
        linked = bytearray(raw)
        placed = []
        for at, kind, symbol, addend in external[i]:
            destination = bindings.get((kind, symbol))
            if destination is not None:
                struct.pack_into("<i", linked, at, destination + addend - va - at)
                placed.append(at)
        remaining = [r for r in row["relocations"] if r["offset"] not in placed]
        require(len(placed) + len(remaining) == len(row["relocations"]), "duplicate field")
        yield i, name, bytes(linked), remaining, placed


def evaluate(node, deps, cc, rows, blob, ids, external, witnesses, excluded, inputs):
    require(digest(node) == TARGET, "node #115")
    keys = {(k, name) for i in ids for _, k, name, _ in external[i]}
    measured = {rows[i]["start"] for i in ids}
    bindings, frames, read, proof, got = anchors(node, deps, cc, keys, measured)
    pair_slots(witnesses, external, keys, bindings, read, frames, proof, got)
    plans = list(prepare(rows, blob, ids, external, bindings))
    result, skipped, counts = [], [], Counter()
    image = bytearray()
    for i, name, code, remaining, placed in plans:
        row = rows[i]
        va, end = row["start"], row["end"]
        require(frames[va] == end, "function boundary")
        if not placed:
            skipped.append(name)
            continue
        raw = original(row, blob)
        target = read(row)
        require(digest(target) == row["target_body_sha256"], "original comparison")
        before = V["compare"](raw, target, row["relocations"])
        after = V["compare"](code, target, remaining)
        require(before["relocation_qualified"] and after["relocation_qualified"], "unexplained mismatch")
        require(after["raw_equal"] == (not remaining), "ambiguous complete match")
        # Corrupt every resolved field. A retained mask must never hide a bad call.
        wrong = bytearray(code)
        for at in placed:
            require(wrong[at:at+4] == target[at:at+4], "call displacement")
            wrong[at] ^= 1
        require(not V["compare"](wrong, target, remaining)["relocation_qualified"],
                "remaining mask hid a bad placement")
        counts.update(functions=1, bytes=len(code), placed=len(placed),
                      unresolved=len(remaining), exact=int(after["raw_equal"]),
                      exact_bytes=len(code) if after["raw_equal"] else 0,
                      before=before["raw_equal_bytes"], after=after["raw_equal_bytes"])
        result.append(dict(id=name, start=va, end=end, wave=row["wave"], index=row["index"], record=i,
                           source_offset=len(image), source_body_sha256=digest(code),
                           unlinked_sha256=digest(raw), target_body_sha256=digest(target),
                           placed=placed, relocations=remaining, before=before["raw_equal_bytes"],
                           after=after["raw_equal_bytes"]))
        image.extend(code)
    require(len(ids) == len(skipped) + len(result), "partition")
    return {"bindings.json": encode(proof), "linked-code.bin": bytes(image),
            "linked-comparison.json": encode(dict(target_sha256=TARGET, base_registry_sha256=BASE,
                inputs=inputs, excluded=excluded, summary=counts, records=result, skipped=skipped))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, required=True, help="pre-placement registration snapshot")
    parser.add_argument("--objects", type=Path, required=True, help="post-ThinLTO release/deps directory")
    parser.add_argument("--deps", type=Path, help="existing collections harness release/deps")
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--output", type=Path, help="write a new export instead of comparing")
    args = parser.parse_args()
    rows, blob, ids, witnesses, excluded, inputs = corpus(args.registry)
    objects, external = extract(args.objects, rows, blob)
    print("Compiler verification", len(objects), "objects", len(rows), "complete sections")
    with tempfile.TemporaryDirectory() as tmp:
        deps = args.deps or C["rebuild_harness"](Path(tmp))
        files = evaluate((ROOT / V["TARGET"]).read_bytes(), deps, args.cc, rows, blob, ids, external,
                         witnesses, excluded, inputs)
    files["external-symbols.json"] = encode(objects)
    if args.output:
        args.output.mkdir(parents=True, exist_ok=False)
    for name, data in files.items():
        if args.output:
            (args.output / name).write_bytes(data)
        else:
            require(data == (HERE / name).read_bytes(), name)
        print(digest(data), name)
    print(json.loads(files["linked-comparison.json"])["summary"])


if __name__ == "__main__":
    main()
