"""Recover #115 Rust sysroot external loads and calls from post-LTO objects."""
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
CENSUS = PACKETS / "RE-002-node115-sysroot-residual-census"
B = runpy.run_path(str(PACKETS / "RE-002-node115-btree-iterator-fields/rebuild.py"))
V = runpy.run_path(str(PACKETS / "RE-002-node115-rust-sysroot-identity/verify.py"))
U, C, digest, require = (B[k] for k in ("U", "C", "digest", "require"))
BASE = "85c66545713dc0c661723fcea741b3019fa27a585923747f80d8f6cb389a5998"
INPUT = "38e8cb00c4889f5e9a790219ffca0b1b254549331307ac4f1e3940e05816acdf"
BODIES = "2f6df753c73de0242118fe37f2cd18dd29ce7842b1ace3729c4da7fccb633d14"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def corpus():
    metadata = (CENSUS / "census.json").read_bytes()
    blob = (CENSUS / "bodies.bin").read_bytes()
    require(digest(metadata) == INPUT and digest(blob) == BODIES, "residual census revision")
    return json.loads(metadata)["records"], blob


def original(row, blob):
    off = row["source_offset"]
    raw = blob[off:off + row["end"] - row["start"]]
    require(digest(raw) == row["source_body_sha256"], "unlinked section")
    return raw


def extract(root, rows, blob):
    """Obtain the undefined NOTYPE symbol of each external rel32. No node input."""
    groups = defaultdict(list)
    for i, row in enumerate(rows):
        groups[row["harness"], row["object"]].append((i, row))
    objects, fields = [], {}
    for (name, path), group in sorted(groups.items()):
        data = (root / name / "target/x86_64-unknown-linux-gnu/release/deps" / path).read_bytes()
        obj = V["Obj"](name, path, data)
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
                require(addend == -4 and raw[at:at+4] == bytes(4), "unexpected input field")
                external.append([at, kind, s["name"]])
            fields[i] = external
            members.append(dict(record=i, section=sh, external=external))
        objects.append(dict(harness=name, object=path, sha256=digest(data), members=members))
    return objects, fields


def cohort(registry, rows):
    data = registry.read_bytes()
    require(digest(data) == BASE, "registration snapshot")
    active = {r["start"]: r for r in json.loads(data)["windows"]
              if r["id"].startswith("node115-rsc-") and
              r["evidence"] == str(CENSUS.relative_to(ROOT) / "census.json")
              and r["source"]["body_sha256"] != r["target_body_sha256"]}
    selected = {}
    for i, r in enumerate(rows):
        if r["start"] in active:
            w = active[r["start"]]
            require(w["end"] == r["end"] and w["source"]["body_sha256"] == r["source_body_sha256"]
                    and w["target_body_sha256"] == r["target_body_sha256"]
                    and w["relocations"]["pointer"] == ["records", i, "relocations"], "prior window")
            selected[i] = w["id"]
    require(len(selected) == len(active) == 1203, "active cohort")
    return selected, [active[rows[i]['start']] for i in selected]


def anchors(node, deps, cc, names, measured):
    fixed, proof, _, frames, _, read = B["anchors"](node, deps, cc)
    std, thin = [json.loads((U[k] / "census.json").read_bytes()) for k in ("STD", "THIN")]
    resolver = U["Resolver"](node, U["anchor_table"](std, thin), read, fixed["_Unwind_Resume"])
    bound, ambiguous = {}, []
    for k, name in sorted(names):
        if name in fixed and k == (4 if name == "_Unwind_Resume" else 9):
            options = [fixed[name]]
        elif name in resolver.anchors:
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
    return bound, frames, read, proof


def prepare(rows, blob, ids, external, bindings):
    # Finish every placement before reading any caller comparison bytes.
    for i, name in ids.items():
        row = rows[i]
        va = row["start"]
        raw = original(row, blob)
        linked = bytearray(raw)
        placed = []
        for at, kind, symbol in external[i]:
            destination = bindings.get((kind, symbol))
            if destination is not None:
                struct.pack_into("<i", linked, at, destination - 4 - va - at)
                placed.append(at)
        remaining = [r for r in row["relocations"] if r["offset"] not in placed]
        require(len(placed) + len(remaining) == len(row["relocations"]), "duplicate field")
        yield i, name, bytes(linked), remaining, placed


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def evaluate(node, deps, cc, rows, blob, ids, external):
    require(digest(node) == TARGET, "node #115")
    keys = {(k, name) for i in ids for _, k, name in external[i]}
    measured = {rows[i]["start"] for i in ids}
    bindings, frames, read, proof = anchors(node, deps, cc, keys, measured)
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
        result.append(dict(id=name, start=va, end=end, census_index=i,
                           source_offset=len(image), source_body_sha256=digest(code),
                           unlinked_sha256=digest(raw), target_body_sha256=digest(target),
                           placed=placed, relocations=remaining, before=before["raw_equal_bytes"],
                           after=after["raw_equal_bytes"]))
        image.extend(code)
    require(len(ids) == len(skipped) + len(result), "partition")
    return {"bindings.json": encode(proof), "linked-code.bin": bytes(image),
            "linked-comparison.json": encode(dict(target_sha256=TARGET, base_registry_sha256=BASE,
                input_sha256=INPUT, bodies_sha256=BODIES, summary=counts, records=result, skipped=skipped))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, required=True, help="pre-placement registration snapshot")
    parser.add_argument("--rsc", type=Path, required=True, help="directory of locked harness build roots")
    parser.add_argument("--deps", type=Path, help="existing collections harness release/deps")
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--output", type=Path, help="write a new export instead of comparing")
    args = parser.parse_args()
    rows, blob = corpus()
    ids, previous = cohort(args.registry, rows)
    objects, external = extract(args.rsc, rows, blob)
    print("Compiler verification", len(objects), "objects", len(rows), "complete sections")
    with tempfile.TemporaryDirectory() as tmp:
        deps = args.deps or C["rebuild_harness"](Path(tmp))
        files = evaluate((ROOT / V["TARGET"]).read_bytes(), deps, args.cc, rows, blob, ids, external)
    files["external-symbols.json"] = encode(objects)
    recorded = {r["id"] for r in json.loads(files["linked-comparison.json"])["records"]}
    files["previous.json"] = encode([r for r in previous if r["id"] in recorded])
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
