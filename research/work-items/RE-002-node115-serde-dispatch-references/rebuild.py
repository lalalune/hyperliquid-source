"""RE-002. Rebuild Serde dispatcher references from post-LTO sections for Linux #115."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import runpy
import struct

HERE = Path(__file__).resolve().parent
PACKETS = HERE.parent
ROOT = PACKETS.parents[1]
P = runpy.run_path(str(PACKETS / "RE-002-node115-thinlto-constant-references/rebuild.py"))
E, V, digest, Image, require, encode, TARGET = (P[k] for k in (
    "E", "V", "digest", "Image", "require", "encode", "TARGET"))
BASE = "11f1ceee1bdbd10bc529368241f0145eb3f78242760e34630f5ea402d51e323d"
RMP = PACKETS / "RE-002-node115-rmp-primitive-link"


def pinned(f, sha):
    data = f.read_bytes()
    require(digest(data) == sha, str(f))
    return data


def inputs(registry):
    db = json.loads(pinned(registry, BASE))
    active = {r["start"]: r for r in db["windows"] if r["target"] == "node115"}
    rows, ids, hashes, blob = [], [], {}, bytearray()
    for wave in ("", "-wave2", "-wave3"):
        path = PACKETS / f"RE-002-node115-serde-monomorph{wave}-census"
        raw = (path / "census.json").read_bytes()
        doc = json.loads(raw)
        bodies = (path / "bodies.bin").read_bytes()
        hashes[path.name] = [digest(raw), digest(bodies)]
        for i, row in enumerate(doc["records"]):
            entry = active[row["start"]]
            require(entry["id"].startswith("node115-serde-mono") and
                    entry["dependency"] == row["dependency"] == "vendored-crates" and
                    entry["end"] == row["end"] and entry["target_body_sha256"] == row["target_body_sha256"]
                    and entry["source"]["body_sha256"] == row["source_body_sha256"], "prior row")
            ids.append(entry["id"])
            rows.append(dict(row, packet=path.name, index=i,
                             source_offset=len(blob) + row["source_offset"]))
        blob.extend(bodies)
    require(len(set(ids)) == len(rows) == 599 and len(blob) == 393492, "three census inputs")
    return rows, ids, blob, hashes, active


def imports(image, deps, fields, measured, active):
    keys = {(k, n) for entries in fields.values() for _, k, n, _ in entries}
    bound, _, _, proof, got = E["anchors"](image.node, deps, "gcc", keys, measured)
    # The earlier ThinLTO experiment established this name at independent call sites.
    earlier = json.loads(pinned(E["HERE"] / "bindings.json",
        "a06bacc4b8558da113cd5064008d689a829fc734f54fb8b80cf37119d49ebb2c"))
    objects = json.loads(pinned(E["HERE"] / "external-symbols.json",
        "f7fa6c906adb93d0db276e8ed9c4ff1739a7764692b475ade834e616d431e02c"))
    members = {m["record"]: m for o in objects for m in o["members"]}
    std = json.loads((PACKETS / "RE-002-node115-thinlto-std-vendor-census/census.json").read_bytes())
    prior, = [p for p in earlier["peers"] if p["name"].endswith("24panic_const_add_overflow")]
    outside = []
    for i, off in prior["refs"]:
        if i >= len(std["records"]):
            continue
        r = std["records"][i]
        w = active[r["start"]]
        if w["start"] in measured or w["relocations"] is not None:
            continue
        _, kind, name, add = next(f for f in members[i]["external"] if f[0] == off)
        require(name == prior["name"] and kind == 9, "outside symbol")
        src = w["source"]
        require(src["encoding"] == "binary", "peer encoding")
        with (ROOT / src["path"]).open("rb") as f:
            f.seek(src["offset"])
            code = f.read(r["end"] - r["start"])
        require(code == image.text(r) and digest(code) == src["body_sha256"], "outside caller")
        slot = r["start"] + off - add + struct.unpack_from("<i", code, off)[0]
        require(slot in got and slot == prior["slot"], "overflow slot")
        outside.append([i, w["id"], off, slot])
    require(len({r[1] for r in outside}) >= 2, "overflow witnesses")
    bound[9, prior["name"]] = prior["slot"]
    data = pinned(RMP / "linked-code.bin", "403308651d110ea419b8142df7f38cfb4d7f98fec3de6ff355010a950225d2d5")
    doc = json.loads(pinned(RMP / "linked-comparison.json",
        "48a0672665cadc07eba84efadc8db7647a32ac6d3298f72ba6097005e13fc633"))
    require(doc["target_sha256"] == TARGET, "formatter digest")
    fmt = []
    for row in doc["records"]:
        for field in row["fields"]:
            if field["name"] != "Unexpected":
                continue
            site = int(row["id"].rsplit("-", 1)[1], 16)
            off = field["offset"]
            at = row["offset"]
            code = data[at:at + row["length"]]
            require(site not in measured and code == image.text(active[site])
                    and digest(code) == row["sha256"], "outside MessagePack caller")
            slot = site + off - field["addend"] + struct.unpack_from("<i", code, off)[0]
            require(field["kind"] == 9 and slot in got and slot == field["destination"], "formatter GOT")
            fmt.append([site, off, slot])
    require(len(set(v[0] for v in fmt)) >= 2 and len(set(v[2] for v in fmt)) == 1, "formatter agreement")
    for kind, name in sorted(keys):
        if kind == 9 and re.fullmatch(
                r"_ZN65_\$LT\$serde_core\.\.de\.\.Unexpected\$u20\$as\$u20\$core\.\.fmt\.\.Display\$GT\$3fmt17h[0-9a-f]{16}E", name):
            bound[kind, name] = fmt[0][2]
    proof["overflow"] = outside
    proof["formatter"] = fmt
    proof["unresolved"] = [f for f in proof["unresolved"] if tuple(f[:2]) not in bound]
    proof["bindings"] = [[k, n, v] for (k, n), v in sorted(bound.items())]
    return bound, proof


def jump_tables(image, obj, section, start):
    uses = defaultdict(list)
    for at, kind, ix, add in obj.rel.get(section, []):
        sym = obj.syms[ix]
        key = sym["shndx"]
        if (kind == 2 and key and not sym["value"] and obj.secname[key].startswith(".rodata.")
                and obj.rel.get(key)):
            uses[key].append((at, add))
    for key, refs in uses.items():
        raw, cells = obj.section(key), obj.rel[key]
        require(len(raw) == 4*len(cells) and raw == bytes(len(raw)), "switch data")
        bases = sorted({add + 4 for _, add in refs})
        require(bases[0] == 0 and all(0 <= v < len(raw) and not v % 4 for v in bases), "table bases")
        addends = []
        for off, kind, ix, add in cells:
            sym = obj.syms[ix]
            require(off == 4*len(addends) and kind == 2 and sym["shndx"] == section
                    and sym["value"] == 0, "switch target")
            dest = add - off + max(b for b in bases if b <= off)
            require(0 <= dest < image.frames[start] - start, "local branch")
            addends.append(add)
        choices = []
        for va in image.starts[start + addends[0]]:
            table = b"".join(struct.pack("<i", start + add - va - 4*i) for i, add in enumerate(addends))
            if image.ro.startswith(table, va - image.rova):
                choices.append((va, table))
        require(len(choices) == 1, "unique switch")
        va, table = choices[0]
        require(not image.ro.startswith(table, va+4-image.rova), "shifted switch")
        yield dict(va=va, section=key, sha256=digest(table), cells=addends, refs=refs)


def candidates(image, obj, section, measured):
    """Enumerate full-FDE candidates outside this census using every non-relocation byte."""
    code = obj.section(section)
    n = len(code)
    rels = obj.rel.get(section, [])
    if not 15 <= n <= 65536 or n - len(rels)*4 < 12:
        return []
    spans, end = [], 0
    for at, kind, _, _ in rels:
        if kind not in (2, 4, 9) or at < end or code[at:at+4] != bytes(4):
            return []
        if end != at:
            spans.append((end, code[end:at]))
        end = at+4
    if end < n:
        spans.append((end, code[end:]))
    spans.sort(key=lambda item: -len(item[1]))
    return [a for a in image.sizes[n] if a not in measured and
            all(image.node.startswith(key, a + image.shift + off) for off, key in spans)]


def nearest(a, choices):
    first, *rest = sorted(choices, key=lambda v: abs(v-a))
    require(not rest or abs(first-a) < abs(rest[0]-a), "distance tie")
    return first


def family(name):
    symbol = name.split("17h")[0]
    if symbol.endswith("6custom") and "rmp_serde..decode..Error" in symbol:
        return "decoder"
    if "alloc..vec..into_iter..IntoIter" in symbol and symbol.endswith("4drop"):
        return "iterator"
    if symbol.endswith("ptr58drop_in_place$LT$serde_core..private..content..Content$GT$"):
        return "content"
    if symbol.endswith("content28ContentDeserializer$LT$E$GT$12invalid_type"):
        return "invalid"
    if symbol.endswith("private2de7content18content_unexpected"):
        return "unexpected"
    if symbol.endswith("Deserializer$LT$R$GT$17peek_invalid_type") and "serde_json" in symbol:
        return "peek"


def helper_index(image, path, rows, external, objects, measured):
    # Only two named families use external definitions. Evaluate other unique shapes
    # as a separate negative trial. No body is selected by caller displacement.
    requests = defaultdict(set)
    for i, fields in external.items():
        requests[rows[i]["bin_name"]].update(n for _, k, n, _ in fields if k == 4)
    definitions = defaultdict(list)
    sites, catalog = {}, []
    for pack, names in sorted(requests.items()):
        for file in sorted(path.glob(pack + "-*.rcgu.o")):
            if file.name.endswith(".rcgu.o.rcgu.o"):
                continue
            member = V["Obj"]("thin", file.name, file.read_bytes())
            for sym in member.syms:
                name, j = sym["name"], sym["shndx"]
                if name in names and sym["type"] == 2 and j in member.func_of and not sym["value"]:
                    definitions[pack, name].append((file.name, j))
                    sites[file.name, j] = name
    uses = {}
    for item in objects:
        filename = item["object"]
        obj = V["Obj"]("thin", filename, (path / filename).read_bytes())
        for row in item["members"]:
            i = row["record"]
            for off, k, ix, add in obj.rel.get(row["section"], []):
                if k != 4:
                    continue
                sym = obj.syms[ix]
                name, j = sym["name"], sym["shndx"]
                if j in obj.func_of and not sym["value"]:
                    source = filename, j
                    sites[source] = name
                    ext = False
                elif not j and len(definitions[rows[i]["bin_name"], name]) == 1:
                    source, = definitions[rows[i]["bin_name"], name]
                    ext = True
                else:
                    continue
                uses[i, off] = source, ext, add
    lookup = {}
    for filename in sorted({f for f, _ in sites}):
        data = (path / filename).read_bytes()
        obj = V["Obj"]("thin", filename, data)
        sha = digest(data)
        for f, j in sorted(sites):
            if filename != f:
                continue
            name = sites[f, j]
            choices = candidates(image, obj, j, measured)
            lookup[f, j] = len(catalog)
            catalog.append(dict(file=f, object_sha256=sha, section=j, name=name, role=family(name),
                                source_sha256=digest(obj.section(j)), length=len(obj.section(j)),
                                masked=[t[0] for t in obj.rel.get(j, [])], candidates=choices))
    regions = {a for method in catalog if method["role"] == "invalid" for a in method["candidates"]}
    require(len(regions) == 5, "content error helpers")
    paths = defaultdict(list)
    trials = defaultdict(list)
    for (i, at), (src, ext, add) in sorted(uses.items()):
        ref = lookup[src]
        method = catalog[ref]
        options, role, start = method["candidates"], method["role"], rows[i]["start"]
        if not options:
            continue
        if ext and len(options) == 1:
            trials[i].append(dict(offset=at, addend=add, helper=ref, va=options[0]))
        if not role or ext != (role in ("decoder", "iterator")):
            continue
        if role == "content":
            # The nearest destructor alone may be from another instantiation.
            # Select the destructor in the closest separate Content error cluster.
            reference = nearest(start, regions)
            destination = nearest(reference, options)
        else:
            reference = start
            destination = nearest(start, options)
        paths[i].append(dict(offset=at, addend=add, helper=ref, basis=role, kind=4,
                             reference=reference, va=destination))
    return catalog, paths, trials


def place(code, a, ref):
    pos = ref["offset"]
    require(code[pos:pos+4] == bytes(4), "input rel32")
    struct.pack_into("<i", code, pos, ref["va"] + ref["addend"] - a - pos)


def compare(rows, ids, blob, image, plan, trials, catalog):
    results, omitted, totals, kinds = [], [], Counter(), Counter()
    linked = bytearray()
    for i, row in enumerate(rows):
        a, end = row["start"], row["end"]
        source = E["original"](row, blob)
        code = bytearray(source)
        selected = {r["offset"]: r for r in plan[i]}
        require(len(selected) == len(plan[i]), "duplicate operand")
        pending = []
        for field in row["relocations"]:
            ref = selected.get(field["offset"])
            if ref is None:
                pending.append(field)
                continue
            require((ref["kind"], ref["addend"]) == (field["kind"], field["addend"]), "field kind")
            place(code, a, ref)
            kinds[ref["basis"]] += 1
        require(len(selected) + len(pending) == len(row["relocations"]), "field count")
        target = image.text(row)
        before = V["compare"](source, target, row["relocations"])
        after = V["compare"](code, target, pending)
        require(before["relocation_qualified"] and after["relocation_qualified"], f"comparison {hex(a)}")
        require(after["raw_equal"] == (not pending), "exactness")
        for trial in trials[i]:
            off = trial["offset"]
            seen = struct.unpack_from("<i", target, off)[0] + a + off - trial["addend"]
            trial.update(observed=seen, mismatch=trial["va"] != seen)
            totals.update(shape_trials=1, rejected_shapes=int(trial["mismatch"]))
        for pos, ref in selected.items():
            require(code[pos:pos+4] == target[pos:pos+4], "linked field")
            shifted = bytearray(source)
            place(shifted, a, dict(ref, va=ref["va"] + 8))
            require(shifted[pos:pos+4] != target[pos:pos+4], "shifted field")
            if "helper" in ref:
                opts = catalog[ref["helper"]]["candidates"]
                for alt in opts:
                    if alt == ref["va"]:
                        continue
                    wrong = bytearray(source)
                    place(wrong, a, dict(ref, va=alt))
                    require(wrong[pos:pos+4] != target[pos:pos+4], "alternate helper")
                    totals["alternatives"] += 1
                if ref["basis"] == "content":
                    totals["simple_nearest_misses"] += int(nearest(a, opts) != ref["va"])
        if not selected:
            omitted.append(ids[i])
            continue
        damaged = bytearray(code)
        damaged[min(selected)] ^= 1
        require(not V["compare"](damaged, target, pending)["relocation_qualified"], "field corruption")
        totals.update(functions=1, bytes=len(code), fields=len(selected), unresolved=len(pending),
                      before=before["raw_equal_bytes"], after=after["raw_equal_bytes"],
                      exact=int(after["raw_equal"]))
        results.append(dict(id=ids[i], record=i, start=a, end=end, source_offset=len(linked),
                            unlinked_sha256=digest(source), source_body_sha256=digest(code),
                            target_body_sha256=digest(target), before=before["raw_equal_bytes"],
                            after=after["raw_equal_bytes"], fields=sorted(plan[i], key=lambda r: r["offset"]),
                            relocations=pending))
        linked.extend(code)
    return results, omitted, totals, kinds, bytes(linked)


def reconstruct(path, registry):
    rows, ids, blob, hashes, active = inputs(registry)
    measured = {r["start"] for r in rows}
    objects, external = E["extract"](path, rows, blob)
    image = Image()
    bindings, proof = imports(image, path, external, measured, active)
    print("Verified", len(rows), "sections and", len(bindings), "named bindings")
    image.starts = defaultdict(list)
    for offset in range(0, len(image.ro)-3, 4):
        addr = image.rova + offset
        va = addr + struct.unpack_from("<i", image.ro, offset)[0]
        if 0x1400000 <= va < 0x6200000:
            image.starts[va].append(addr)
    tables = {}
    for obj in objects:
        source = V["Obj"]("thin", obj["object"], (path / obj["object"]).read_bytes())
        for item in obj["members"]:
            i = item["record"]
            tables[i] = list(jump_tables(image, source, item["section"], rows[i]["start"]))
    print("Tables", sum(map(len, tables.values())))
    catalog, plans, trials = helper_index(image, path, rows, external, objects, measured)
    for i, refs in external.items():
        for at, kind, name, add in refs:
            if (kind, name) in bindings:
                plans[i].append(dict(offset=at, basis="binding", kind=kind, symbol=name, addend=add,
                                     va=bindings[kind, name]))
        for table in tables[i]:
            for at, add in table["refs"]:
                plans[i].append(dict(offset=at, basis="table", kind=2, addend=add, va=table["va"]))
    results, omitted, totals, kinds, code = compare(rows, ids, blob, image, plans, trials, catalog)
    require((totals["functions"], totals["fields"], totals["unresolved"], totals["exact"])
            == (599, 6457, 6995, 0), "comparison totals")
    require((totals["before"], totals["after"], totals["alternatives"], totals["simple_nearest_misses"],
             totals["shape_trials"], totals["rejected_shapes"]) == (345395, 367715, 73993, 384, 41, 37),
            "byte and control totals")
    print(dict(totals))
    print(dict(kinds))
    return {
        "linked-code.bin": code,
        "linked-comparison.json": encode(dict(target_sha256=TARGET, registry_sha256=BASE,
            inputs=hashes, summary=totals, categories=kinds, records=results, skipped=omitted)),
        "predictions.json": encode(dict(objects=objects, bindings=proof, helpers=catalog,
            switches={i: v for i, v in tables.items() if v}, direct_shape_trials=trials)),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--objects", type=Path, required=True)
    parser.add_argument("--registry", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    files = reconstruct(args.objects, args.registry)
    if args.output:
        args.output.mkdir(parents=True, exist_ok=False)
    for name, data in files.items():
        if args.output:
            (args.output / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, name)
        print(digest(data), name)


if __name__ == "__main__":
    main()
