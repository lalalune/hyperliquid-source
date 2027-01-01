"""Recover Wave 20 BTree panic locations from disjoint older Rust callers."""
import argparse
from collections import defaultdict
from itertools import product
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
MONO = "RE-002-node115-wave20-sysroot-mono-census"
W = runpy.run_path(str(HERE.parent / "RE-002-node115-wave20-alloc-drop-link" / "rebuild.py"))
U = runpy.run_path(str(HERE.parent / "RE-002-node115-sysroot-call-link" / "rebuild.py"))
C, A, S, digest, require = W["C"], W["A"], U["S"], U["digest"], U["require"]
PROFILES = ("cg1", "cg2", "cg16")
OLDER = ("rust-tls-runtime", "rust-vendor-wave5", "thinlto-wave3", "thinlto-wave4", "thinlto-wave5")
FAMILIES = {"next", "next_back", "dying_next", "wrap_copy", "drop", "insertion_sort_shift_left",
            "small_sort_general_with_scratch"}


def select(root):
    packet = root / MONO
    blob = (packet / "windows.json").read_bytes()
    source = (packet / "bodies.bin").read_bytes()
    data = json.loads(blob)
    require(data["target_binary"]["sha256"] == S["TARGET"] and
            data["summary"]["bodies_bin_sha256"] == digest(source), "original inputs")
    # The original Wave 20 merge retained the A/B and L1Map IDs at overlapping extents.
    inputs, other = W["inputs"](root)
    previous = {(x["start"], x["end"]) for _, x, *_ in other}
    l1 = (HERE.parent / "RE-002-node115-l1map-alloc-targets" / "comparisons.json").read_bytes()
    previous.update((r["start"], r["end"]) for r in json.loads(l1)["new_windows"])
    rows, excluded, outside, initial = [], [], [], []
    for i, (x, r) in enumerate(zip(data["windows"], data["records"], strict=True)):
        va, end = r["start"], r["end"]
        require(x["id"] == f"node115-w20-sysroot-mono-{va:x}" and (x["start"], x["end"]) == (va, end)
                and x["dependency"] == r["dependency"] and
                x["relocations"]["pointer"] == ["records", i, "relocations"], "original window")
        if (va, end) in previous:
            excluded.append(x["id"])
            continue
        if not r["relocations"]:
            initial.append(x["id"])
            continue
        if r["demangled"].split("::")[-1] not in FAMILIES:
            outside.append(x["id"])
            continue
        offset = r["source_offset"]
        raw = source[offset:offset + end - va]
        require(digest(raw) == x["source"]["body_sha256"] == r["source_body_sha256"]
                and offset == x["source"]["offset"], "source digest")
        key = digest(raw), tuple((f["offset"], f["kind"], f["addend"]) for f in r["relocations"])
        rows.append((x, r, raw, key))
    require((len(rows), len(excluded), len(outside), len(initial)) == (521, 500, 235, 38), "mono selection")
    meta = dict(mono_sha256=digest(blob), l1_sha256=digest(l1), previous=inputs, excluded=excluded,
                outside=outside, originally_raw=initial)
    return rows, meta


def templates(directory, wanted):
    selected = defaultdict(list)
    for p in sorted(directory.glob("hl_w20_sm_bin-*.rcgu.o")):
        if ".hl_w20_sm_lib-" not in p.name and ".hl_w20_sm_bin." not in p.name:
            continue
        blob = p.read_bytes()
        if not blob.startswith(b"\x7fELF"):
            continue
        obj = U["Object"](blob)
        for name, i in obj.functions.items():
            raw = obj.section(i)
            key = digest(raw), tuple(f[:3] for f in sorted(obj.fields[i]))
            if key in wanted:
                selected[key].append((re.sub(r"\.llvm\.\d+$", "", name), obj, i))
    return selected


def family(name):
    return name.split("17h")[0]


def decode(obj, index, resolver, fixed, locations):
    fields = []
    for pos, kind, addend, ref in sorted(obj.fields[index]):
        name, sec, value, _ = ref
        require(addend == -4 and obj.section(index)[pos:pos + 4] == bytes(4), "compiler addend")
        if kind == 2:
            section = obj.section(sec)
            require(value == 0 and len(section) == 24 and len(obj.fields[sec]) == 1, "location layout")
            (offset, ptr_kind, add, (_, file_sec, val, _)), = obj.fields[sec]
            require((offset, ptr_kind) == (0, 1), "absolute source path relocation")
            size, line, column = struct.unpack_from("<QII", section, 8)
            path = obj.section(file_sec)[val + add:val + add + size].decode()
            require(path.endswith("/library/alloc/src/collections/btree/navigate.rs"), "location file")
            name = f"{path}:{line}:{column}"
            choices = resolver.options(obj, kind, ref)
            require(choices and locations.setdefault(name, choices) == choices, "location alternatives")
        elif kind == 9 and name in resolver.anchors:
            slot, = resolver.slots[resolver.verify_anchor(name)]
            require(fixed.setdefault(name, slot) == slot, "GOT binding")
        else:
            require(name in fixed and kind == (4 if name == "_Unwind_Resume" else 9), "named reference")
        fields.append((pos, kind, addend, name))
    return tuple(fields)


def older_callers(rows, body):
    families = {family(r["symbol"]) for _, r, *_ in rows if "btree" in r["symbol"]}
    measured = {x["start"] for x, *_ in rows}
    out = defaultdict(list)
    for group in OLDER:
        packet = HERE.parent / f"RE-002-node115-{group}-census"
        original = (packet / "bodies.bin").read_bytes()
        for r in json.loads((packet / "census.json").read_bytes())["records"]:
            name = family(r["symbol"])
            if name not in families:
                continue
            va = r["start"]
            require(va not in measured and r["dependency"] == "rust-alloc", "overlapping witness")
            target = body(r)
            offset = r["source_offset"]
            raw = original[offset:offset + len(target)]
            require(digest(raw) == r["source_body_sha256"] and
                    C["compare"](raw, target, r["relocations"])["relocation_qualified"],
                    "earlier source and FDE")
            fields = [f for f in r["relocations"] if f["kind"] == 2]
            if len(fields) != 2:
                continue
            addresses = []
            for f in fields:
                pos = f["offset"]
                require(f["width"] == 4 and f["addend"] == -4 and raw[pos:pos + 4] == bytes(4),
                        "earlier PC32")
                addresses.append(va + pos + struct.unpack_from("<i", target, pos)[0] - f["addend"])
            out[name].append(dict(packet=packet.name, va=va, symbol=r["symbol"], source_sha256=digest(raw),
                                  field_offsets=[f["offset"] for f in fields], addresses=addresses))
    return out


def generate(root, objects, cc):
    node = S["NODE"].read_bytes()
    require(digest(node) == S["TARGET"], "wrong node #115")
    rows, meta = select(root)
    deps = {cg: objects / cg / W["TRIPLE"] / "release/deps" for cg in PROFILES}
    wrapper = A["rallocx_wrapper"](deps["cg16"], cc)
    body, fixed, helpers = A["index_node"](node, wrapper)
    anchors = U["anchor_table"](*(json.loads((U[n] / "census.json").read_bytes()) for n in ("STD", "THIN")))
    resolver = U["Resolver"](node, anchors, body, fixed["_Unwind_Resume"])
    prior = older_callers(rows, body)
    locations, choices, used = {}, {}, {}
    for cg in PROFILES:
        group = [t for t in rows if t[1]["build"] == cg]
        sources = templates(deps[cg], {t[3] for t in group})
        for window, r, raw, key in group:
            matches = [(n, o, i) for n, o, i in sources[key] if family(n) == family(r["symbol"])]
            require(matches and all(o.section(i) == raw for _, o, i in matches), "compiler member")
            fields, = {decode(o, i, resolver, fixed, locations) for _, o, i in matches}
            aliases = sorted({n for n, _, _ in matches})
            sym = r["symbol"] if r["symbol"] in aliases else aliases[0]
            va = window["start"]
            refs = [n for _, kind, _, n in fields if kind == 2]
            neighbors = [p for p in prior[family(sym)] if abs(p["va"] - va) < 65536]
            if not refs:
                require(not neighbors, "unexpected PC32 witness")
                mode, options = "named", [()]
            elif neighbors:
                require(len({p["va"] for p in neighbors}) >= 2, "insufficient witnesses")
                observed, = {tuple(p["addresses"]) for p in neighbors}
                require(len(refs) == len(set(refs)) == len(observed) == 2 and
                        all(address in locations[n] for address, n in zip(observed, refs)),
                        "older references disagree with compiler Locations")
                for p in neighbors:
                    used[str(p["va"])] = p
                mode, options = "witness", [observed]
            else:
                mode, options = "finite", list(product(*(locations[n] for n in refs)))
                require(1 < len(options) <= 256, "finite limit")
            choices[va] = (fields, sym, aliases, refs, [p["va"] for p in neighbors], mode, options)
    output = {"linked": (bytearray(), []), "finite": (bytearray(), [])}
    for window, r, raw, _ in sorted(rows, key=lambda t: t[0]["start"]):
        va = window["start"]
        fields, sym, aliases, refs, nearby, mode, options = choices[va]
        trials = {U["place"](raw, fields, va, {**fixed, **dict(zip(refs, values))}): values
                  for values in options}
        require(len(trials) == len(options), "duplicate candidate")
        target = body(window)
        require(target in trials, "no match " + window["id"])
        values = trials[target]
        bindings = {**fixed, **dict(zip(refs, values))}
        linked = U["place"](raw, fields, va, bindings)
        if refs:
            invalid = next(a for a in locations[refs[0]] if a != values[0])
            bindings[refs[0]] = invalid
        else:
            invalid = fixed["memcmp"]
            bindings[fields[0][3]] = invalid
        wrong = U["place"](raw, fields, va, bindings)
        before = sum(a == b for a, b in zip(raw, target))
        require(linked == target and wrong != target and before == r["raw_equal_bytes"], "control")
        archive, records = output["finite" if mode == "finite" else "linked"]
        records.append(dict(id=window["id"], source_symbol=sym, prior_symbol=r["symbol"], aliases=aliases,
                            build=r["build"], dependency=r["dependency"], source_sha256=digest(raw),
                            fields=fields, mode=mode, witnesses=nearby, candidates=len(trials),
                            locations=values, offset=len(archive), length=len(linked), sha256=digest(linked),
                            before_raw_equal_bytes=before, control_binding=invalid,
                            wrong_binding_mismatches=sum(a != b for a, b in zip(wrong, target))))
        archive.extend(linked)
    require((len(output["linked"][1]), len(output["finite"][1])) == (509, 12), "placement totals")
    files = {}
    for label, (archive, records) in output.items():
        report = dict(target_sha256=S["TARGET"], linked_sha256=digest(archive), bytes=len(archive),
                      fixed_bindings=fixed, anchors=resolver.used, locations=locations,
                      raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records))
        if label == "linked":
            report.update(selection=meta, witnesses=used, allocator_helpers=helpers, wrapper_sha256=digest(wrapper))
        report["records"] = records
        files[label + "-code.bin"] = bytes(archive)
        files[label + "-comparison.json"] = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-root", type=Path, default=HERE.parent)
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    root = args.evidence_root.resolve()
    with tempfile.TemporaryDirectory() as tmp:
        objects = args.objects or Path(tmp)
        if not args.objects:
            for profile in PROFILES:
                subprocess.run(["sh", str(root / MONO / "harness/build.sh"), profile[2:], tmp], check=True)
        outputs = generate(root, objects.resolve(), args.cc)
    for name, blob in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(blob)
        else:
            require((HERE / name).read_bytes() == blob, name + " differs")
        print(digest(blob), name)


if __name__ == "__main__":
    main()
