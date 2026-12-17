"""Link Rust BTree removal callers via independent node layout and panic witnesses."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import re
import runpy
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
B = runpy.run_path(str(HERE.parent / "RE-002-node115-btree-data-link/rebuild.py"))
R = runpy.run_path(str(HERE.parent / "RE-002-node115-sort-reverse-link/rebuild.py"))
A, U, O, T, C, S, digest, require = [B[n] for n in ("A", "U", "O", "T", "C", "S", "digest", "require")]
LEAF = "14remove_leaf_kv17h"
TRACK = "18remove_kv_tracking17h"
RADIUS = 256 * 1024


def inputs(root, deps, overlay):
    pending, sources, _ = O["select"]()
    directories = [root / "thinlto-surge/x86_64-unknown-linux-gnu/release/deps",
                   *sorted(root.glob("pr-merger-1-*/release/deps"))]
    if overlay:
        directories = sorted(overlay.glob("**/release/deps")) + directories
    by_file = defaultdict(list)
    for cgu, rows in pending.items():
        for identifier, row, raw in rows:
            if TRACK in row["symbol"]:
                path = next(d / cgu for d in directories if (d / cgu).is_file())
                by_file[path].append((identifier, row["symbol"], row, raw))
    packet = A["COLL"]
    archive = (packet / "bodies.bin").read_bytes()
    listing = (packet / "census.json").read_bytes()
    sources[packet.name] = dict(census_sha256=digest(listing), bodies_sha256=digest(archive))
    members = {}
    for path in sorted(deps.glob("*hl_w12_coll*.rcgu.o")):
        blob = path.read_bytes()
        if not blob.startswith(b"\x7fELF") or TRACK.encode() not in blob:
            continue
        for symbol in U["Object"](blob).functions:
            name = T["canonical"](symbol)
            if TRACK in name:
                require(members.setdefault(name, path) == path, "duplicate collection symbol")
    for row in json.loads(listing)["windows"]:
        name, start = row["source_symbol"], row["source_body_offset"]
        if TRACK in name:
            raw = archive[start:start + row["end"] - row["start"]]
            by_file[members[name]].append((row["id"], name, row, raw))
    callers, helpers = {}, {}
    for path, rows in by_file.items():
        obj = U["Object"](path.read_bytes())
        indexes = {T["canonical"](n): i for n, i in obj.functions.items()}
        for identifier, symbol, row, original in rows:
            i = indexes[T["canonical"](symbol)]
            raw, refs = obj.section(i), sorted(obj.fields[i])
            require(raw == original and digest(raw) == row["source_body_sha256"] and
                    [f[:3] for f in refs] == [(f["offset"], f.get("type", f.get("kind")), f["addend"])
                                              for f in row["relocations"]], "compiler source")
            fields = []
            for pos, kind, add, ref in refs:
                key = T["canonical"](ref[0] or obj.sections[ref[1]].removeprefix(".text."))
                require((kind == 4 and LEAF in key or kind == 9 and key == "memcpy")
                        and add == -4 and raw[pos:pos + 4] == bytes(4), "source relocation")
                fields.append((pos, kind, add, key))
            first, second = [f[3] for f in fields if f[1] == 4]
            va = row["start"]
            require(first == second and va not in callers and row["dependency"] == "rust-alloc",
                    "two calls to one leaf")
            callers[va] = identifier, symbol, row, raw, fields, first
            if first in indexes:
                helpers[va] = obj, indexes[first]
    require(len(callers) == 109 and helpers, "BTree callers")
    va = min(helpers)
    return callers, sources, (callers[va][-1], *helpers[va])


def panic_template(helper, resolver):
    name, obj, index = helper
    body, refs = obj.section(index), sorted(obj.fields[index])
    i, = [j for j, f in enumerate(refs) if f[3][0] == R["FMT"]]
    start = refs[i][0] - 21
    tpl, fields, payloads = body[start:start + 25], [], {}
    for pos, kind, add, ref in refs[i - 2:i + 1]:
        key = B["data_key"](obj, ref, resolver, payloads) if kind == 2 else ref[0]
        fields.append((pos - start, kind, add, key))
    require([f[:3] for f in fields] == [(3, 2, -4), (10, 2, -4), (21, 9, -4)]
            and fields[1][3].endswith("/alloc/src/collections/btree/node.rs:1360:31")
            and fields[2][3] == R["FMT"], "leaf error template")
    evidence = dict(source_symbol=name, source_sha256=digest(body), first=start,
                    length=len(tpl), sha256=digest(tpl), fields=fields, payloads=payloads)
    return tpl, fields, payloads, evidence


def decode(tmp, items):
    """Decode entire source sections and witness FDEs, requiring complete instruction boundaries."""
    path = tmp / "functions.bin"
    for i in range(0, len(items), 48):
        group = items[i:i + 48]
        path.write_bytes(b"".join(b for _, b in group))
        lines = subprocess.check_output(["objdump", "-D", "-z", "-b", "binary", "-m", "i386:x86-64",
                                         "--insn-width=16", path], text=True)
        decoded = [line.split("\t") for line in lines.splitlines() if "\t" in line]
        k = base = 0
        for va, body in group:
            instructions = []
            offset = 0
            while offset < len(body):
                address, raw, op = decoded[k][:3]
                ins = bytes.fromhex(raw)
                require(int(address.strip().removesuffix(":"), 16) == base + offset and ins and
                        body[offset:offset + len(ins)] == ins and "(bad)" not in op and ".byte" not in op,
                        "instruction boundary")
                instructions.append((offset, ins, op.strip()))
                offset += len(ins)
                k += 1
            base += len(body)
            yield va, instructions
        require(k == len(decoded), "extra bytes")


def layout(instructions):
    loads, memory = defaultdict(list), set()
    for off, _, op in instructions:
        if "%rsp" in op or "%rip" in op:
            continue
        for value in re.findall(r"(?<!-)0x([0-9a-f]+)\(", op):
            displacement = int(value, 16)
            memory.add(displacement)
            if op.startswith("movzwl "):
                loads[displacement].append(off)
    size, = [s for s, sites in loads.items() if len(sites) == max(map(len, loads.values()))]
    # A pointer followed by an eleven-element array gives a potential second array offset.
    candidates = sorted(d for d in memory if 8 < d < size - 2 and (d - 8) % 11 == 0)
    return dict(length_field=size, loads=loads[size], array_offsets=candidates)


def witnesses(tmp, callers, template, frames, body, fixed):
    tpl, fields, payloads, _ = template
    lit, loc, _ = [f[3] for f in fields]
    messages = payloads[lit]["candidates"]
    locations = payloads[loc]["candidates"]
    members = sorted(callers)
    matches, regions = [], {}
    for va, end in sorted(frames.items()):
        if va in callers or not any(va < m <= va + RADIUS for m in members):
            continue
        raw = body(va)
        pos = -1
        while True:
            pos = raw.find(tpl[:3], pos + 1)
            if pos < 0 or pos + len(tpl) > len(raw):
                break
            address = va + pos
            location = R["edge"](raw[pos + 10:pos + 14], address + 10)
            if location not in locations:
                continue
            message = R["edge"](raw[pos + 3:pos + 7], address + 3)
            if message not in messages:
                continue
            linked = U["place"](tpl, fields, address, {**fixed, loc: location, lit: message})
            if linked == raw[pos:pos + len(tpl)]:
                require(va not in regions, "multiple leaf panic sites")
                matches.append((va, raw))
                regions[va] = dict(start=va, end=end, sha256=digest(raw), panic_at=pos,
                                   message=message, location=location, panic_sha256=digest(linked))
    for va, instructions in decode(tmp, matches):
        pos = regions[va]["panic_at"]
        ops = [(p - pos, text.split()[0]) for p, _, text in instructions if pos <= p < pos + len(tpl)]
        require(ops == [(0, "lea"), (7, "lea"), (14, "mov"), (19, "call")], "panic instructions")
        regions[va]["layout"] = layout(instructions)
    require(not callers.keys() & regions.keys(), "measured caller as witness")
    return regions


def compatible(a, b):
    return a["length_field"] == b["length_field"] and a["array_offsets"] == b["array_offsets"]


def generate(root, deps, overlay):
    node = S["NODE"].read_bytes()
    require(digest(node) == S["TARGET"], "wrong node #115")
    callers, sources, helper = inputs(root, deps, overlay)
    text, = [s for s in C["sections"](node) if s["name"] == ".text"]
    delta = text["offset"] - text["address"]
    frames = {f["start"]: f["end"] for f in C["fde_extents"](node)[1] if f["section"] == ".text"}
    ordered = sorted(frames)
    require(all(frames[a] <= b for a, b in zip(ordered, ordered[1:])), "overlapping FDEs")

    def body(va):
        return node[va + delta:frames[va] + delta]

    def read(row):
        va = row["start"]
        target = body(va)
        require(frames[va] == row["end"] and digest(target) == row["target_body_sha256"], "FDE digest")
        return target

    resolver = U["Resolver"](node, {}, read, None)
    fixed = R["panic_bindings"](resolver.slots, read)
    fixed["memcpy"], = resolver.slots["memcpy"]
    template = panic_template(helper, resolver)
    with tempfile.TemporaryDirectory() as tmp:
        regions = witnesses(Path(tmp), callers, template, frames, body, fixed)
        items = [(v, row[3]) for v, row in sorted(callers.items())]
        profiles = {v: layout(ins) for v, ins in decode(Path(tmp), items)}
    predictions = {}
    for va, profile in profiles.items():
        nearby = [w for w, region in regions.items() if va - RADIUS <= w < va and
                  region["layout"]["length_field"] == profile["length_field"]]
        eligible = [w for w in nearby if compatible(profile, regions[w]["layout"])]
        require(eligible, "no layout-compatible witness")
        predictions[va] = nearby, eligible
    outputs = {}
    for mode in ("linked", "finite"):
        archive, records, misses = bytearray(), [], []
        for va, (nearby, eligible) in predictions.items():
            if (len(eligible) == 1) != (mode == "linked"):
                continue
            identifier, symbol, row, raw, fields, callee = callers[va]

            def link(addr):
                return U["place"](raw, fields, va, {**fixed, callee: addr})

            possible = {addr: link(addr) for addr in eligible}
            target = read(row)
            chosen, = [addr for addr, linked in possible.items() if linked == target]
            code = possible[chosen]
            require(len(set(possible.values())) == len(possible), "repeated binding")
            alternate = next(addr for addr in eligible + list(regions) if addr != chosen)
            wrong = link(alternate)
            before = sum(a == b for a, b in zip(raw, target))
            require(before < len(raw) and wrong != target and len(target) == len(raw), "negative control")
            baseline = max(nearby)
            if baseline != chosen:
                old = link(baseline)
                misses.append(dict(id=identifier, binding=baseline, sha256=digest(old),
                                   mismatches=[i for i, (a, b) in enumerate(zip(old, target)) if a != b]))
            records.append(dict(id=identifier, source_symbol=symbol, dependency=row["dependency"],
                                source_sha256=digest(raw), fields=fields, callee=callee, layout=profiles[va],
                                length_candidates=nearby, trials={k: digest(b) for k, b in possible.items()},
                                binding=chosen, offset=len(archive), length=len(raw), sha256=digest(code),
                                before_raw_equal_bytes=before, wrong_binding=alternate,
                                wrong_binding_mismatches=sum(a != b for a, b in zip(wrong, target))))
            archive.extend(code)
        report = dict(target_sha256=S["TARGET"], mode=mode, inputs=sources, fixed_bindings=fixed,
                      panic=template[3], witnesses=regions, linked_sha256=digest(archive), bytes=len(archive),
                      raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records),
                      baseline_misses=misses, records=records)
        outputs[mode + "-code.bin"] = bytes(archive)
        outputs[mode + "-comparison.json"] = (json.dumps(report, indent=2) + "\n").encode()
    return outputs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--objects", type=Path, default=C["ROOT"] / "work/target")
    parser.add_argument("--collection-deps", type=Path)
    parser.add_argument("--overlay", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        deps = args.collection_deps or C["rebuild_harness"](Path(tmp))
        outputs = generate(args.objects.resolve(), deps.resolve(), args.overlay)
    for name, blob in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(blob)
        else:
            require((HERE / name).read_bytes() == blob, name + " differs")
        print(digest(blob), name)


if __name__ == "__main__":
    main()
