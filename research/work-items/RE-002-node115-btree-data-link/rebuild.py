"""Predict BTree panic and literal references between disjoint endpoint witnesses."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
OLDER = HERE.parent / "RE-002-node115-thinlto-import-link"
O = runpy.run_path(str(OLDER / "rebuild.py"))
A, U, T, C, S, digest, require = [O[n] for n in ("A", "U", "T", "C", "S", "digest", "require")]
METHODS = ("16insert_recursing", "25merge_tracking_child_edge", "8do_merge",
           "15bulk_steal_left", "16bulk_steal_right")


def method(symbol):
    if "btree" not in symbol:
        return None
    return next((m for m in METHODS if symbol.split("17h")[0].endswith(m)), None)


def select(root, deps, overlay):
    pending, inputs, _ = O["select"]()
    previous = {r["id"] for label in ("linked", "finite")
                for r in json.loads((OLDER / (label + "-comparison.json")).read_bytes())["records"]}
    directories = [root / "thinlto-surge/x86_64-unknown-linux-gnu/release/deps",
                   *sorted(root.glob("pr-merger-1-*/release/deps"))]
    if overlay:
        directories = sorted(overlay.glob("**/release/deps")) + directories
    paths = {}
    for directory in directories:
        for path in directory.glob("*.rcgu.o"):
            if path.name in pending:
                paths.setdefault(path.name, path)
    by_file = defaultdict(list)
    for cgu, rows in pending.items():
        for identifier, r, raw in rows:
            if method(r["symbol"]):
                require(identifier not in previous, "earlier result overlap")
                by_file[paths[cgu]].append((identifier, r["symbol"], r, raw))
    packet = A["COLL"]
    listing = (packet / "census.json").read_bytes()
    source = (packet / "bodies.bin").read_bytes()
    inputs[packet.name] = dict(census_sha256=digest(listing), bodies_sha256=digest(source))
    extra = [r for r in json.loads(listing)["windows"] if method(r["source_symbol"])]
    names = {r["source_symbol"] for r in extra}
    members = {}
    for path in sorted(deps.glob("*hl_w12_coll*.rcgu.o")):
        blob = path.read_bytes()
        if not blob.startswith(b"\x7fELF") or b"btree" not in blob:
            continue
        for n in U["Object"](blob).functions:
            key = T["canonical"](n)
            if key in names:
                require(members.setdefault(key, path) == path, "ambiguous collection member")
    for r in extra:
        name, offset = r["source_symbol"], r["source_body_offset"]
        raw = source[offset:offset + r["end"] - r["start"]]
        require(digest(raw) == r["source_body_sha256"], "collection body")
        by_file[members[name]].append((r["id"], name, r, raw))
    return by_file, inputs


def data_key(obj, ref, resolver, payloads):
    _, index, value, size = ref
    section = obj.sections[index]
    raw = obj.section(index)
    require(value == 0 and size in (0, len(raw)), "source data extent")
    if section.startswith(".rodata"):
        require(not obj.fields[index] and 32 <= len(raw) <= 142, "constant payload")
        name = digest(raw)
        if name not in payloads:
            addresses = []
            at = resolver.ro.find(raw)
            while at >= 0:
                addresses.append(resolver.ro_va + at)
                at = resolver.ro.find(raw, at + 1)
            require(addresses, "missing constant")
            payloads[name] = dict(kind="literal", sha256=name, size=len(raw), candidates=addresses)
        return name
    require(section.startswith(".data.rel.ro") and len(raw) == 24, "Location section")
    (offset, kind, addend, (_, path_sec, val, _)), = obj.fields[index]
    require((offset, kind) == (0, 1), "Location path pointer")
    size, line, column = struct.unpack_from("<QII", raw, 8)
    path = obj.section(path_sec)[val + addend:val + addend + size].decode()
    name = f"{path}:{line}:{column}"
    choices = resolver.options(obj, 2, ref)
    require(choices, "no complete Location")
    entry = dict(kind="Location", size=24, candidates=choices)
    require(payloads.setdefault(name, entry) == entry, "inconsistent Location")
    return name


def templates(by_file, resolver, fixed):
    grouped, payloads, seen = defaultdict(list), {}, set()
    for p, rows in by_file.items():
        obj = U["Object"](p.read_bytes())
        symbols = {T["canonical"](n): i for n, i in obj.functions.items()}
        for identifier, symbol, r, original in rows:
            index = symbols[T["canonical"](symbol)]
            raw, refs = obj.section(index), sorted(obj.fields[index])
            require(raw == original and [f[:3] for f in refs] ==
                    [(f["offset"], f.get("type", f.get("kind")), f["addend"]) for f in r["relocations"]],
                    "compiler source mismatch")
            require(r["start"] not in seen and r["dependency"] == "rust-alloc", "duplicate extent")
            seen.add(r["start"])
            unknown, fields = [], []
            for pos, kind, addend, ref in refs:
                require(addend == -4 and raw[pos:pos + 4] == bytes(4), "compiler field")
                if kind == 2:
                    key = data_key(obj, ref, resolver, payloads)
                else:
                    key = ref[0] or obj.sections[ref[1]]
                    choices = T["options"](resolver, obj, kind, ref)
                    if len(choices) == 1:
                        require(fixed.setdefault(key, choices[0]) == choices[0], "binding conflict")
                    else:
                        unknown.append(key)
                fields.append((pos, kind, addend, key))
            grouped[method(symbol)].append((r["start"], identifier, symbol, r, raw, fields, unknown))
    require(len(seen) == 341, "eligible BTree members")
    return grouped, payloads


def witness(entry, body, payloads):
    va, identifier, symbol, row, source, fields, _ = entry
    refs = [dict(offset=p, kind=k, width=4, addend=a) for p, k, a, _ in fields]
    target = body(row)
    require(C["compare"](source, target, refs)["relocation_qualified"], "witness qualification")
    observed, positions = {}, []
    for pos, kind, addend, key in fields:
        if kind != 2:
            continue
        address = va + pos + struct.unpack_from("<i", target, pos)[0] - addend
        require(address in payloads[key]["candidates"] and observed.setdefault(key, address) == address,
                "unverified witness data reference")
        positions.append((pos, key))
    return dict(id=identifier, va=va, symbol=symbol, source_sha256=digest(source), references=positions), observed


def runs(grouped):
    for family, members in sorted(grouped.items()):
        current = []
        for item in sorted(members):
            if current and item[0] - current[-1][0] >= 65536:
                yield family, current
                current = []
            current.append(item)
        if current:
            yield family, current


def generate(root, deps, overlay, cc):
    node = S["NODE"].read_bytes()
    require(digest(node) == S["TARGET"], "wrong node #115")
    by_file, inputs = select(root, deps, overlay)
    wrapper = A["rallocx_wrapper"](deps, cc)
    body, fixed, helpers = A["index_node"](node, wrapper)
    std, thin = [json.loads((U[n] / "census.json").read_bytes()) for n in ("STD", "THIN")]
    resolver = U["Resolver"](node, U["anchor_table"](std, thin), body, fixed["_Unwind_Resume"])
    for name, address in fixed.items():
        if name.startswith("_rjem_"):
            require(not resolver.slots[name], "allocator slot collision")
            resolver.slots[name].append(address)
    chain = O["error_chain"](std, node, resolver)
    grouped, payloads = templates(by_file, resolver, fixed)
    placements, pending, short, unresolved = [], [], [], []
    for family, members in runs(grouped):
        if len(members) < 3:
            short.extend(t[1] for t in members)
            continue
        low, left = witness(members[0], body, payloads)
        high, right = witness(members[-1], body, payloads)
        require(left == right and len(left) >= 4, "endpoint disagreement")
        run = len(placements)
        placements.append(dict(method=family, low=low, high=high, addresses=left))
        for va, identifier, symbol, r, raw, fields, unknown in members[1:-1]:
            if unknown:
                unresolved.append(dict(id=identifier, calls=sorted(set(unknown))))
                continue
            require(all(key in left for _, kind, _, key in fields if kind == 2), "missing witness")
            bindings = {**fixed, **left}
            linked = U["place"](raw, fields, va, bindings)
            bad_key = next(key for _, kind, _, key in fields
                           if kind == 2 and len(payloads[key]["candidates"]) > 1)
            alternate = next(v for v in payloads[bad_key]["candidates"] if v != bindings[bad_key])
            wrong = U["place"](raw, fields, va, {**bindings, bad_key: alternate})
            pending.append((va, identifier, symbol, r, raw, fields, run, linked, bad_key, alternate, wrong))
    code, records = bytearray(), []
    for _, identifier, symbol, r, raw, fields, run, linked, key, alternate, wrong in sorted(pending):
        target = body(r)
        before = sum(a == b for a, b in zip(raw, target))
        require(linked == target and wrong != target and before < len(target), "comparison " + identifier)
        records.append(dict(id=identifier, source_symbol=symbol, dependency=r["dependency"], run=run,
                            fields=fields, source_sha256=digest(raw), offset=len(code), length=len(linked),
                            sha256=digest(linked), before_raw_equal_bytes=before, control_key=key,
                            control_binding=alternate, wrong_binding_mismatches=sum(a != b for a, b in zip(wrong, target))))
        code.extend(linked)
    require((len(records), len(placements), len(short), len(unresolved)) == (289, 17, 6, 12), "BTree totals")
    report = dict(target_sha256=S["TARGET"], inputs=inputs, wrapper_sha256=digest(wrapper),
                  allocator_helpers=helpers, fixed_bindings=fixed, error_chain=chain, anchors=resolver.used,
                  linked_sha256=digest(code), bytes=len(code),
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records),
                  short_runs=short, unresolved=unresolved, payloads=payloads, runs=placements, records=records)
    return {"linked-code.bin": bytes(code),
            "linked-comparison.json": (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()}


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
