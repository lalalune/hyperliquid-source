"""Reconstruct Rust BTree VacantEntry calls across compiler codegen units."""
import argparse
from collections import defaultdict
from itertools import product
import json
from pathlib import Path
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-002-node115-btree-data-link"
B = runpy.run_path(str(BASE / "rebuild.py"))
A, U, O, T, C, S, digest, require = [B[n] for n in ("A", "U", "O", "T", "C", "S", "digest", "require")]


def selected(name):
    return "btree" in name and "12insert_entry17h" in name


def sources(root, deps, overlay):
    pending, _, _ = O["select"]()
    directories = [root / "thinlto-surge/x86_64-unknown-linux-gnu/release/deps",
                   *sorted(root.glob("pr-merger-1-*/release/deps"))]
    if overlay:
        directories = sorted(overlay.glob("**/release/deps")) + directories
    paths, by_file = {}, defaultdict(list)
    for directory in directories:
        for path in sorted(directory.glob("*.rcgu.o")):
            paths.setdefault(path.name, path)
    for name, rows in pending.items():
        for identifier, r, raw in rows:
            if selected(r["symbol"]):
                by_file[paths[name]].append((identifier, r["symbol"], r, raw))
    packet = A["COLL"]
    archive = (packet / "bodies.bin").read_bytes()
    rows = [r for r in json.loads((packet / "census.json").read_bytes())["windows"] if selected(r["source_symbol"])]
    members = {}
    for path in sorted(deps.glob("*hl_w12_coll*.rcgu.o")):
        blob = path.read_bytes()
        if not blob.startswith(b"\x7fELF") or b"insert_entry" not in blob:
            continue
        for symbol in U["Object"](blob).functions:
            name = T["canonical"](symbol)
            if selected(name):
                require(members.setdefault(name, path) == path, "duplicate collection symbol")
    for r in rows:
        name, start = r["source_symbol"], r["source_body_offset"]
        raw = archive[start:start + r["end"] - r["start"]]
        require(digest(raw) == r["source_body_sha256"], "unlinked collection bytes")
        by_file[members[name]].append((r["id"], name, r, raw))
    callers, wanted = [], defaultdict(set)
    for path, rows in by_file.items():
        obj = U["Object"](path.read_bytes())
        indexes = {T["canonical"](n): i for n, i in obj.functions.items()}
        group = path.parent, path.name.split(".")[0]
        for identifier, symbol, row, original in rows:
            i = indexes[T["canonical"](symbol)]
            raw, refs = obj.section(i), sorted(obj.fields[i])
            require(raw == original and [f[:3] for f in refs] ==
                    [(f["offset"], f.get("type", f.get("kind")), f["addend"]) for f in row["relocations"]],
                    "entry section or original relocations")
            for _, kind, _, ref in refs:
                if kind == 2 or "16insert_recursing17h" in ref[0]:
                    require(ref[0] and ref[1] == 0, "external reference")
                    wanted[group].add(ref[0])
            callers.append((row["start"], identifier, symbol, row, obj, i, group))
    return sorted(callers), wanted


def definitions(wanted):
    result = {}
    for group, symbols in wanted.items():
        directory, prefix = group
        for p in sorted(directory.glob(prefix + ".*.rcgu.o")):
            blob = p.read_bytes()
            if not blob.startswith(b"\x7fELF") or not any(n.encode() in blob for n in symbols):
                continue
            obj = U["Object"](blob)
            table, = [s for s in obj.sh if s[1] == 2]
            for pos in range(table[4], table[4] + table[5], 24):
                ptr, _, _, sec, val, size = struct.unpack_from("<IBBHQQ", blob, pos)
                if not 0 < sec < len(obj.sh):
                    continue
                start = obj.sh[table[6]][4] + ptr
                name = blob[start:blob.index(0, start)].decode()
                if name not in symbols:
                    continue
                require((group, name) not in result, "duplicate external definition")
                result[group, name] = obj, (name, sec, val, size)
    return result


def helper_candidates(obj, index, resolver, fixed, run, extents, native, payloads):
    raw, refs = obj.section(index), sorted(obj.fields[index])
    fields, bindings = [], {}
    for offset, kind, add, ref in refs:
        if kind == 2:
            key = B["data_key"](obj, ref, resolver, payloads)
            value = run["addresses"].get(key)
            if value is None or value not in payloads[key]["candidates"]:
                return None
        else:
            key = ref[0] or obj.sections[ref[1]]
            choices = T["options"](resolver, obj, kind, ref)
            if len(choices) != 1:
                return None
            value = choices[0]
            require(fixed.setdefault(key, value) == value, "inconsistent helper symbol")
        bindings[key] = value
        fields.append((offset, kind, add, key))
    candidates = sorted(va for va in extents[len(raw)]
                        if U["place"](raw, fields, va, bindings) == native(va, len(raw)))
    return dict(source_sha256=digest(raw), length=len(raw), fields=fields, bindings=bindings,
                considered=len(extents[len(raw)]), candidates=candidates)


def generate(root, deps, overlay, cc):
    node = S["NODE"].read_bytes()
    require(digest(node) == S["TARGET"], "wrong node #115")
    # Recompute every run and both of its disjoint endpoint address witnesses.
    previous = B["generate"](root, deps, overlay, cc)
    for name, blob in previous.items():
        require(blob == (BASE / name).read_bytes(), "BTree witness replay")
    anchor_data = previous["linked-comparison.json"]
    runs = json.loads(anchor_data)["runs"]
    callers, wanted = sources(root, deps, overlay)
    definitions_by_name = definitions(wanted)
    body, fixed, _ = A["index_node"](node, A["rallocx_wrapper"](deps, cc))
    std, thin = [json.loads((U[n] / "census.json").read_bytes()) for n in ("STD", "THIN")]
    resolver = U["Resolver"](node, U["anchor_table"](std, thin), body, fixed["_Unwind_Resume"])
    for name, value in fixed.items():
        if name.startswith("_rjem_"):
            resolver.slots[name].append(value)
    chain = O["error_chain"](std, node, resolver)
    text, = [s for s in C["sections"](node) if s["name"] == ".text"]
    shift = text["offset"] - text["address"]
    extents = defaultdict(list)
    for f in C["fde_extents"](node)[1]:
        if f["section"] == ".text":
            extents[f["end"] - f["start"]].append(f["start"])

    def native(va, length):
        return node[va + shift:va + shift + length]

    helpers, payloads, deferred, pending = {}, {}, defaultdict(list), []
    for va, identifier, symbol, row, obj, i, group in callers:
        nearby = [j for j, r in enumerate(runs) if r["method"] == "16insert_recursing"
                  and 0 < va - r["high"]["va"] < 2**24]
        if not nearby:
            deferred["no_nearby_run"].append(identifier)
            continue
        number = max(nearby, key=lambda j: runs[j]["high"]["va"])
        run = runs[number]
        entry, = [v for n, v in run["addresses"].items() if n.endswith("/entry.rs:416:46")]
        following, = [v for n, v in run["addresses"].items() if n.endswith("/node.rs:694:9")]
        require(following - entry == 48, "expected one intervening Location")
        refs = sorted(obj.fields[i])
        name, = [ref[0] for _, _, _, ref in refs if "16insert_recursing17h" in ref[0]]
        key = f"{number}/{name}"
        callee, (_, index, val, size) = definitions_by_name[group, name]
        require(callee.functions[name] == index and not val and size == len(callee.section(index)),
                "complete helper section")
        helper = helper_candidates(callee, index, resolver, fixed, run, extents, native, payloads)
        require(helpers.setdefault(key, helper) == helper, "inconsistent helper witnesses")
        if helper is None:
            deferred["incomplete_helper"].append(identifier)
            continue
        fields, choices = [], {}
        for offset, kind, addend, ref in refs:
            field_name = ref[0] or obj.sections[ref[1]]
            if kind == 2:
                other, data = definitions_by_name[group, field_name]
                field_name = B["data_key"](other, data, resolver, payloads)
                addresses = payloads[field_name]["candidates"]
                if field_name.endswith("/node.rs:670:9"):
                    require(entry + 24 in addresses, "intervening object is not the source Location")
                    addresses = [entry + 24]
                else:
                    require(len(addresses) == 1 and payloads[field_name]["kind"] == "literal", "entry constant")
            elif field_name == name:
                require(kind == 4, "direct call")
                addresses = helper["candidates"]
            else:
                addresses = T["options"](resolver, obj, kind, ref)
                if len(addresses) != 1:
                    addresses = []
            require(choices.setdefault(field_name, addresses) == addresses, "inconsistent reference")
            fields.append((offset, kind, addend, field_name))
        if not all(choices.values()):
            deferred["unplaced_call"].append(identifier)
            continue
        raw = obj.section(i)
        trials = {U["place"](raw, fields, va, dict(zip(choices, values))): values
                  for values in product(*choices.values())}
        require(len(trials) == len(helper["candidates"]), "candidate counts")
        pending.append((va, identifier, symbol, row, raw, fields, key, name, choices, trials))
    output = {"linked": (bytearray(), []), "finite": (bytearray(), [])}
    failed = []
    for va, identifier, symbol, row, raw, fields, key, name, choices, trials in pending:
        target = body(row)
        if target not in trials:
            failed.append(dict(id=identifier, helper=key, predictions=[
                dict(sha256=digest(code), differing_offsets=[j for j, (a, b) in enumerate(zip(code, target)) if a != b])
                for code in trials]))
            continue
        bindings = dict(zip(choices, trials[target]))
        code = U["place"](raw, fields, va, bindings)
        wrong = U["place"](raw, fields, va, {**bindings, name: fixed["_Unwind_Resume"]})
        require(code == target and wrong != target, "raw comparison or control")
        archive, records = output["linked" if len(trials) == 1 else "finite"]
        records.append(dict(id=identifier, source_symbol=symbol, dependency=row["dependency"],
                            source_sha256=digest(raw), fields=fields, helper=key, bindings=bindings,
                            candidates=len(trials), offset=len(archive), length=len(raw), sha256=digest(code),
                            before_raw_equal_bytes=sum(a == b for a, b in zip(raw, target)),
                            wrong_binding_mismatches=sum(a != b for a, b in zip(wrong, target))))
        archive.extend(code)
    require((len(callers), len(output["linked"][1]), len(output["finite"][1]), len(failed))
            == (223, 75, 56, 6), "entry placement totals")
    files = {}
    for label, (archive, records) in output.items():
        report = dict(target_sha256=S["TARGET"], witnesses_sha256=digest(anchor_data),
                      linked_sha256=digest(archive), bytes=len(archive),
                      raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records))
        if label == "linked":
            report.update(error_chain=chain, payloads=payloads, anchors=resolver.used, helpers=helpers,
                          deferred=deferred, failed=failed)
        report["records"] = records
        files[label + "-comparison.json"] = (json.dumps(report, indent=2) + "\n").encode()
        files[label + "-code.bin"] = bytes(archive)
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--objects", type=Path, default=C["ROOT"] / "work/target")
    parser.add_argument("--collection-deps", type=Path)
    parser.add_argument("--overlay", type=Path)
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        deps = args.collection_deps or C["rebuild_harness"](Path(tmp))
        outputs = generate(args.objects.resolve(), deps.resolve(), args.overlay, args.cc)
    for name, blob in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(blob)
        else:
            require((HERE / name).read_bytes() == blob, name + " differs")
        print(digest(blob), name)


if __name__ == "__main__":
    main()
