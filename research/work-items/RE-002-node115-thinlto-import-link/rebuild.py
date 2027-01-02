"""Replay Linux #115 Rust imports from ten older ThinLTO and vendor censuses."""
import argparse
from collections import defaultdict
from itertools import product
import json
from math import prod
from pathlib import Path
import runpy
import struct
import subprocess

HERE = Path(__file__).resolve().parent
T = runpy.run_path(str(HERE.parent / "RE-002-node115-sysroot-thin-link" / "rebuild.py"))
F = runpy.run_path(str(HERE.parent / "RE-002-node115-wave20-num-fmt-link" / "rebuild.py"))
U, A, C, S, require, digest = [T[k] for k in ("U", "A", "C", "S", "require", "digest")]
PREFIXES = {"thinlto-std-vendor": "thinlto", "thinlto-wave2": "w2-thinlto",
            **{f"thinlto-wave{i}": f"w{i}-thinlto-{{}}" for i in (3, 4, 5)},
            "rust-tls-runtime": "rust-tls-rt-{}",
            **{f"rust-vendor-wave{i}": f"rust-vendor-w{i}-{{}}" for i in (5, 6, 7, 8)}}


def report(group, variant="linked"):
    f = HERE.parent / f"RE-002-node115-{group}-link" / (variant + "-comparison.json")
    return json.loads(f.read_bytes())


def select():
    previous = set()
    for group in ("rawvec-layout", "sort-census", "sysroot-thin"):
        for variant in ("linked", "finite"):
            f = HERE.parent / f"RE-002-node115-{group}-link" / (variant + "-comparison.json")
            if f.is_file():
                previous.update(r["id"] for r in json.loads(f.read_bytes())["records"])
    reserved = set(map(int, report("wave20-mono")["witnesses"]))
    reserved.update(r["va"] for r in report("wave20-num-fmt")["anchors"].values())
    groups, roots, excluded = defaultdict(list), {}, []
    for group, prefix in PREFIXES.items():
        packet = HERE.parent / f"RE-002-node115-{group}-census"
        listing = (packet / "census.json").read_bytes()
        original = (packet / "bodies.bin").read_bytes()
        roots[packet.name] = dict(census_sha256=digest(listing), bodies_sha256=digest(original))
        for r in json.loads(listing)["records"]:
            dep = r["dependency"]
            if dep not in ("rust-alloc", "rust-core", "rust-std") or r["source_body_sha256"] == r["target_body_sha256"]:
                continue
            va = r["start"]
            identifier = f"node115-{prefix.format(dep)}-{va:x}"
            if identifier in previous:
                continue
            if va in reserved:
                excluded.append(identifier)
                continue
            offset = r["source_offset"]
            raw = original[offset:offset + r["end"] - va]
            require(digest(raw) == r["source_body_sha256"], "census source hash")
            groups[r["cgu"]].append((identifier, r, raw))
    require(sum(map(len, groups.values())) == 2364 and len(excluded) == 33, "prior Rust cohort")
    return groups, roots, excluded


def error_chain(std, node, resolver):
    libdir = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir"],
                                          text=True).strip())
    objects = U["objects"](libdir, std)
    text, = [s for s in C["sections"](node) if s["name"] == ".text"]
    shift = text["offset"] - text["address"]
    starts = [f["start"] for f in C["fde_extents"](node)[1]
              if f["section"] == ".text" and f["end"] - f["start"] == 19]
    callee, = [n for n in resolver.anchors if n.endswith("8rust_oom")]
    address = resolver.verify_anchor(callee)
    steps = []
    for suffix in ("26___rust_alloc_error_handler", "18handle_alloc_error"):
        (member, name, obj, i), = [(m, n, o, i) for m, o in objects.items()
                                    for n, i in o.functions.items() if n.endswith(suffix)]
        raw = obj.section(i)
        (pos, kind, addend, ref), = obj.fields[i]
        require(len(raw) == 19 and (pos, kind, addend, ref[0]) == (15, 9, -4, callee),
                "error wrapper or callee")
        slot, = resolver.slots[address]
        fields = [(pos, kind, addend, callee)]
        trials = {va: U["place"](raw, fields, va, {callee: slot}) for va in starts}
        address, = [va for va in starts if trials[va] == node[va + shift:va + shift + len(raw)]]
        own, = resolver.slots[address]
        require(not resolver.slots[name] and own != slot and
                U["place"](raw, fields, address, {callee: own}) != trials[address], "wrapper control")
        resolver.slots[name].append(own)
        steps.append(dict(member=member, symbol=name, source_sha256=digest(raw), callee=callee,
                          callee_slot=slot, va=address, slot=own, sha256=digest(trials[address]),
                          considered=len(starts)))
        callee = name
    require(steps[0]["source_sha256"] == steps[1]["source_sha256"], "wrapper templates")
    return steps


def literal_symbols(directory, addresses):
    result = {}
    for p in sorted(directory.glob("*core-*.rcgu.o.rcgu.o")):
        blob = p.read_bytes()
        if not blob.startswith(b"\x7fELF"):
            continue
        obj = U["Object"](blob)
        symtab, = [s for s in obj.sh if s[1] == 2]
        for pos in range(symtab[4], symtab[4] + symtab[5], 24):
            ptr, _, _, sec, value, length = struct.unpack_from("<IBBHQQ", blob, pos)
            if not 0 < sec < len(obj.sh) or length not in (2, 16, 200):
                continue
            if not obj.sections[sec].startswith(".rodata") or obj.fields[sec]:
                continue
            start = obj.sh[symtab[6]][4] + ptr
            name = blob[start:blob.index(0, start)].decode()
            payload = obj.section(sec)[value:value + length]
            if name.startswith("anon.58baeeae7d5fe476157d296c9f08f803.") and payload in addresses:
                require(result.setdefault(name, addresses[payload]) == addresses[payload], "data symbol")
    require(len(result) == 4, "external digit symbols")
    return result


def targets(obj, refs, resolver, literals):
    selected, fields = {}, []
    for pos, kind, addend, ref in refs:
        key = kind, ref
        if key not in selected:
            selected[key] = len(selected)
        fields.append((pos, kind, addend, selected[key]))
    choices, symbols = [], []
    for kind, ref in selected:
        name, sec, value, size = ref
        if kind == 2 and sec == 0 and name in literals:
            options = [literals[name]]
        else:
            options = T["options"](resolver, obj, kind, ref)
        choices.append(options)
        symbols.append(dict(symbol=name or obj.sections[sec], value=value, size=size, candidates=options))
    return fields, choices, symbols


def generate(root, cc, overlay):
    node = S["NODE"].read_bytes()
    require(digest(node) == S["TARGET"], "node #115")
    pending, inputs, reserved = select()
    thin_dir = root / "thinlto-surge/x86_64-unknown-linux-gnu/release/deps"
    wrapper = A["rallocx_wrapper"](root / "pr-merger-1-w7a/release/deps", cc)
    read, fixed, helpers = A["index_node"](node, wrapper)
    std, thin = [json.loads((U[k] / "census.json").read_bytes()) for k in ("STD", "THIN")]
    resolver = U["Resolver"](node, U["anchor_table"](std, thin), read, fixed["_Unwind_Resume"])
    for name, address in fixed.items():
        if name.startswith("_rjem_"):
            require(not resolver.slots[name], "allocator slot collision")
            resolver.slots[name].append(address)
    chain = error_chain(std, node, resolver)
    addresses, witnesses = F["witness_addresses"](std, resolver)
    literals = literal_symbols(thin_dir, addresses)
    directories = [thin_dir, *sorted(root.glob("pr-merger-1-*/release/deps"))]
    if overlay:
        directories = sorted(overlay.glob("**/release/deps")) + directories
    paths = {}
    for directory in directories:
        for path in sorted(directory.glob("*.rcgu.o")):
            if path.name in pending:
                paths.setdefault(path.name, path)
    failures, skipped = [], defaultdict(list)
    output = {"linked": (bytearray(), []), "finite": (bytearray(), [])}
    for cgu, rows in sorted(pending.items()):
        if cgu not in paths:
            skipped["unavailable_object"].extend(identifier for identifier, _, _ in rows)
            continue
        obj = U["Object"](paths[cgu].read_bytes())
        indexes = {T["canonical"](n): index for n, index in obj.functions.items()}
        for identifier, r, original in rows:
            symbol = T["canonical"](r["symbol"])
            index = indexes[symbol]
            raw, refs = obj.section(index), sorted(obj.fields[index])
            require(raw == original and [f[:3] for f in refs] ==
                    [(f["offset"], f["kind"], f["addend"]) for f in r["relocations"]],
                    "recorded source or relocation table")
            fields, choices, symbols = targets(obj, refs, resolver, literals)
            count = prod(map(len, choices))
            if not 1 <= count <= 256:
                skipped["unresolved" if not count else "limit"].append(identifier)
                continue
            va = r["start"]
            trials = {U["place"](raw, fields, va, values): values for values in product(*choices)}
            require(len(trials) == count, "duplicate candidate output")
            target = read(r)
            if target not in trials:
                require(count == 1, "unexpected finite mismatch")
                prediction, = trials
                failures.append(dict(id=identifier, predicted_sha256=digest(prediction), fields=fields,
                                     references=symbols, differing_offsets=[
                                         i for i, (a, b) in enumerate(zip(prediction, target)) if a != b]))
                continue
            values = trials[target]
            linked = U["place"](raw, fields, va, values)
            invalid = fixed["memcpy"] if values[0] == fixed["memcmp"] else fixed["memcmp"]
            wrong = U["place"](raw, fields, va, (invalid, *values[1:]))
            before = sum(a == b for a, b in zip(raw, target))
            require(linked == target and wrong != target and before < len(raw), "comparison or control")
            archive, records = output["linked" if count == 1 else "finite"]
            records.append(dict(id=identifier, source_symbol=symbol, cgu=cgu, dependency=r["dependency"],
                                source_sha256=digest(raw), fields=fields, references=symbols,
                                candidates=count, bindings=values, offset=len(archive), length=len(raw),
                                sha256=digest(linked), before_raw_equal_bytes=before,
                                wrong_binding_mismatches=sum(a != b for a, b in zip(wrong, target))))
            archive.extend(linked)
    require((len(output["linked"][1]), len(output["finite"][1]), len(failures)) == (292, 69, 1),
            "expected ThinLTO cohort")
    files = {}
    for label, (archive, records) in output.items():
        data = dict(target_sha256=S["TARGET"], linked_sha256=digest(archive), bytes=len(archive),
                    raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records))
        if label == "linked":
            data.update(inputs=inputs, reserved=reserved, allocator_helpers=helpers,
                        wrapper_sha256=digest(wrapper), fixed_bindings=fixed, anchors=resolver.used,
                        error_chain=chain, witnesses=witnesses, literals=literals, skipped=skipped,
                        failures=failures)
        data["records"] = records
        files[label + "-comparison.json"] = (json.dumps(data, indent=2) + "\n").encode()
        files[label + "-code.bin"] = bytes(archive)
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--objects", type=Path, default=C["ROOT"] / "work/target")
    parser.add_argument("--overlay", type=Path)
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, blob in generate(args.objects.resolve(), args.cc, args.overlay).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(blob)
        else:
            require((HERE / name).read_bytes() == blob, name + " differs")
        print(digest(blob), name)


if __name__ == "__main__":
    main()
