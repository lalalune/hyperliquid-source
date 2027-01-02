#!/usr/bin/env python3
"""Independently decode the #115 Storage first-party non-RIP transfers."""
import argparse
from collections import Counter
from contextlib import contextmanager
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import capstone
from byte_progress import load_registry
import bindings
import decoders
import errors
from flow import Binary, Flow, REG, detail, indirect, require, sha
import methods

PINNED_SCOPE = "48b4f9785006ea987952a0817fc22ed8cab2e82fd9c6b0c196839ce034a5ec9a"


def check_registry(inputs, binary, records):
    tables = {t["id"]: t for t in inputs["tables"] + inputs["auxiliary_tables"]}
    seen = set()
    for path in ("research/byte-windows.json", "research/data-windows.json"):
        registry = load_registry(Path.cwd(), path)
        if path.endswith("/byte-windows.json"):
            roots = [w for w in registry["windows"] if w["target"] == "node115" and
                     w["component"] == "storage" and "dependency" not in w]
            roots.sort(key=lambda w: w["start"])
            require(len(roots) == len(inputs["roots"]), "live first-party number differs")
            for row, ref in zip(roots, inputs["roots"]):
                require(all(row[k] == v for k, v in ref.items()), "live first-party root differs")
            # Numeric inter-function endpoints only, excluding local case labels.
            endpoints = {int(v, 16) for s in records["sites"] if s["classification"] in ("static", "dynamic")
                         for v in s["targets"]}
            proofs = records["proofs"]
            methods_seen = {int(v, 16) for row in proofs["header_visitors"]["tables"].values()
                            for v in row["methods"]}
            methods_seen |= {int(v, 16) for row in proofs["clones"].values()
                             for v in row["fallback_methods"]["methods"]}
            require(len(endpoints) == 18 and len(methods_seen) == 22, "numeric destination counts")
            wanted = endpoints | methods_seen
            matched = {}
            for row in registry["windows"]:
                if row["target"] != "node115" or row["start"] not in wanted:
                    continue
                addr = row["start"]
                limit = binary.image.fdes[addr]["end"]
                require(addr not in matched and row["end"] == limit and
                        sha(binary.image.body(addr, limit - addr)) == row["target_body_sha256"],
                        "registered destination extent and digest")
                matched[addr] = row["component"]
            require(set(matched) == wanted, "missing destination")
            for name, group in (("numeric endpoints", endpoints), ("Bytes table methods", methods_seen)):
                print("PASS", name, len(group), json.dumps(Counter(matched[a] for a in group), sort_keys=True))
        for row in registry.get("data_windows", []):
            if row["id"] not in tables:
                continue
            key = row["id"]
            require(key not in seen and row["target"] == "node115" and
                    all(row[k] == v for k, v in tables[key].items()), "live table differs")
            seen.add(key)
        del registry
    require(seen == set(tables), "live tables absent")
    print("PASS registry", len(roots), "roots", len(seen), "data regions including auxiliary tables")


def classify(flow, i, providers):
    a = flow.start
    if i.address in flow.tables:
        return bindings.switch(flow, i.address)
    if i.operands[0].type == REG:
        return bindings.got_call(flow, i) or bindings.trait_call(flow, i)
    if a == 0x22B6220:
        return bindings.snapshot_call(flow, i)
    if a == 0x2A191E0:
        return bindings.point_call(flow, i)
    if a in decoders.SITES:
        return decoders.excluded(flow, i)
    if a in methods.SITES:
        return methods.drops(flow, i)
    return providers.dispatch(flow, i)


def coverage(inputs, tables):
    cells = [t["base"] + 4 * j for t in tables for j in range(len(t["entries"]))]
    declared = [a for row in inputs["tables"] for a in range(row["address"], row["address"] + row["size"], 4)]
    require(len(cells) == len(set(cells)) == 594 and sorted(cells) == sorted(declared), "switch partitions")
    return len(cells)


def collect(binary, inputs):
    providers = errors.Errors(binary)
    proofs = {
        "point_task": bindings.point_task(binary), "snapshot": bindings.snapshot(binary),
        "decoder_outputs": decoders.producers(binary), "slot_path": decoders.slot_path(binary),
        "contract_visitors": methods.visitors(binary, 0x31A0A10, methods.VISITORS),
        "header_visitors": methods.visitors(binary, 0x18BE2A0, methods.HEADER_VISITORS),
        "clones": methods.clones(binary), "archive": methods.archive(binary),
        "scalar_error": methods.scalar_error(binary),
    }
    counts = dict(roots=len(binary.roots), instructions=0, body_bytes=0)
    sites, tables = [], []
    for start, row in binary.roots.items():
        flow = Flow(binary, start)
        counts["instructions"] += len(flow.code)
        counts["body_bytes"] += row["end"] - start
        tables.extend(flow.tables.values())
        for i in flow.code:
            if not indirect(i):
                continue
            require(i.address in flow.live, "site absent from structural graph")
            result = classify(flow, i, providers)
            if hex(i.address) in proofs["scalar_error"]["excluded"]:
                result["path_exclusion"] = "scalar_error"
            elif result["classification"] == "unreachable":
                result["path_exclusion"] = "decoder_outputs"
            sites.append(dict(start=hex(start), **detail(i), **result))
    proofs["error_returns"] = providers.facts
    counts.update(owners=len({s["start"] for s in sites}), sites=len(sites), cells=coverage(inputs, tables))
    require([counts[k] for k in ("roots", "instructions", "body_bytes", "owners", "sites")] ==
            [143, 25901, 116420, 63, 183] and len({s["pc"] for s in sites}) == len(sites), "site coverage")
    counts.update(classification=dict(Counter(s["classification"] for s in sites)),
                  mechanism=dict(Counter(s["mechanism"] for s in sites)),
                  operators=dict(Counter(s["op"] for s in sites)),
                  path_exclusions=dict(Counter(s["path_exclusion"] for s in sites if "path_exclusion" in s)),
                  error_return_functions=len(providers.facts),
                  error_unwind_spills=sum("landing" in s["evidence"] for s in sites),
                  named_imports=dict(Counter(n for s in sites for n in s["target_symbols"])),
                  static_local=sum(s["classification"] == "static" and len(s["targets"]) == 1 for s in sites),
                  dynamic_with_targets=sum(s["classification"] == "dynamic" and len(s["targets"]) > 1 for s in sites))
    for site in sites:
        if site["classification"] == "static":
            require(len(site["targets"]) + len(site["target_symbols"]) == 1, "singleton binding")
        if site["classification"] == "dynamic" and site["targets"]:
            require(site["mechanism"] == "anyhow_object_drop" and len(site["targets"]) in (2, 3),
                    "bounded constructor set")
    return dict(target_sha256=inputs["target_sha256"], inputs_sha256=PINNED_SCOPE,
                summary=counts, sites=sites, proofs=proofs)


@contextmanager
def reject(name, expected):
    try:
        yield
    except ValueError as e:
        require(str(e) == expected, name + " unexpected failure: " + str(e))
        print("REJECT", name, "-", str(e))
    else:
        raise ValueError("control did not reject " + name)


@contextmanager
def patched(mapping, key, value):
    previous = mapping[key]
    try:
        mapping[key] = value
        yield
    finally:
        mapping[key] = previous


def controls(binary, inputs, records):
    sites = records["sites"]
    first = lambda key: next(s for s in sites if s["mechanism"] == key)
    with reject("wrong point task drop", "point slow drop"), patched(binary.rela, 0x6449530, (8, 0x2B1CBC1)):
        bindings.point_task(binary)
    s = first("got_import")
    g = Flow(binary, int(s["start"], 16))
    pc = int(s["pc"], 16)
    with reject("unknown imported symbol", "unexpected dynamic symbol"), patched(
            binary.rela, int(s["evidence"]["slot"], 16), (6, "other")):
        bindings.got_call(g, g.ins[pc])
    with reject("extra uninitialized register path", "no unique binding"):
        g.pred[pc].add(g.start)
        require(bindings.got_call(g, g.ins[pc]) is not None, "no unique binding")
    with reject("truncated table", "switch partitions"):
        table = binary.tables[0]
        with patched(table, "size", table["size"] - 4):
            coverage(inputs, [t for a in binary.roots for t in Flow(binary, a).tables.values()])
    s = first("excluded_error_tag")
    g = Flow(binary, int(s["start"], 16))
    with reject("unguarded destructor", "one entry into destructor block"):
        g.pred[int(s["evidence"]["load"]["pc"], 16)].add(g.start)
        decoders.excluded(g, g.ins[int(s["pc"], 16)])
    s = next(s for s in sites if "landing" in s["evidence"])
    g = Flow(binary, int(s["start"], 16))
    with reject("missing exception attribution", "unique cleanup spill"):
        edge = s["evidence"]["landing"][0]
        g.exceptional.remove(tuple(int(k, 16) for k in edge))
        errors.Errors(binary).dispatch(g, g.ins[int(s["pc"], 16)])
    a = next(iter(errors.CONSTRUCT))
    slot = int(records["proofs"]["error_returns"][hex(a)]["vtable"], 16)
    with reject("bad constructor method", "anyhow method"), patched(binary.rela, slot, (8, 1)):
        errors.constructor(Flow(binary, a))
    with reject("invalid Bytes method", "Bytes method relocation"), patched(binary.rela, 0x648C7F0, (8, 1)):
        methods.vtable(binary, methods.EMPTY)


def main():
    cli = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    cli.add_argument("--registry", action="store_true", help="require the same first-party registry selection")
    cli.add_argument("--save", type=Path, help="write derived records instead of comparing the checked-in records")
    args = cli.parse_args()
    print("Python", sys.version.split()[0], "Capstone", capstone.__version__)
    raw = (HERE / "inputs.json").read_bytes()
    require(sha(raw) == PINNED_SCOPE, "pinned input inventory")
    inputs = json.loads(raw)
    binary = Binary(inputs)
    print("PASS node #115 SHA-256", inputs["target_sha256"])
    records = collect(binary, inputs)
    if args.registry:
        check_registry(inputs, binary, records)
    print(json.dumps(records["summary"], sort_keys=True))
    controls(binary, inputs, records)
    encoded = (json.dumps(records, sort_keys=True, indent=2) + "\n").encode()
    if args.save:
        args.save.write_bytes(encoded)
        print("SAVED records SHA-256", sha(encoded))
    else:
        require((HERE / "records.json").read_bytes() == encoded, "record mismatch")
        print("PASS records SHA-256", sha(encoded))


if __name__ == "__main__":
    main()
