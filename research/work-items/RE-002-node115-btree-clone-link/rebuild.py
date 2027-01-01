"""Link Rust BTreeMap::clone and recursive clone_subtree against independent layout witnesses."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import re
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
P = runpy.run_path(str(HERE.parent / "RE-002-node115-btree-bulk-link/rebuild.py"))
E = runpy.run_path(str(HERE.parent / "RE-002-node115-btree-entry-link/rebuild.py"))
J = runpy.run_path(str(HERE.parent / "RE-002-node115-btree-drop-placement/rebuild.py"))
A, U, S, C, V, D, digest, require = [J[k] for k in ("A", "U", "S", "C", "V", "D", "digest", "require")]
T, L = P["T"], P["L"]
CLONE = "_ZN96_$LT$alloc..collections..btree..map..BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..clone..Clone$GT$5clone"
RECURSE = CLONE + "13clone_subtree17h"
RADIUS = 2**20


def definitions(deps, resolver, fixed):
    census = (A["COLL"] / "census.json").read_bytes()
    archive = (A["COLL"] / "bodies.bin").read_bytes()
    selected = defaultdict(list)
    for r in json.loads(census)["windows"]:
        n = r["source_symbol"]
        if n.startswith((RECURSE, CLONE + "17h")):
            selected[n].append(r)
    records, payloads = {}, {}
    for path in sorted(deps.glob("*hl_w12_coll*.rcgu.o.rcgu.o")):
        blob = path.read_bytes()
        if not blob.startswith(b"\x7fELF") or CLONE.encode() not in blob:
            continue
        obj = U["Object"](blob)
        group = (path.parent, path.name.split(".")[0])
        wanted = {ref[0] for n, i in obj.functions.items() if T["canonical"](n) in selected
                  for _, kind, _, ref in obj.fields[i] if kind == 2 and not ref[1]}
        external = E["definitions"]({group: wanted}) if wanted else {}
        for name, index in obj.functions.items():
            sym = T["canonical"](name)
            if sym not in selected:
                continue
            raw, fields = obj.section(index), []
            for pos, kind, add, ref in sorted(obj.fields[index]):
                require(add == -4 and raw[pos:pos+4] == bytes(4), "source field")
                if kind == 2:
                    other, data = (obj, ref) if ref[1] else external[group, ref[0]]
                    key = P["payload_key"](other, data, resolver, payloads)
                else:
                    key = T["canonical"](ref[0] or obj.sections[ref[1]].removeprefix(".text."))
                    if kind == 9 or key == "_Unwind_Resume":
                        slot, = T["options"](resolver, obj, kind, ref)
                        require(fixed.setdefault(key, slot) == slot, "slot")
                    else:
                        require(kind == 4 and (key.startswith(RECURSE) or "drop_in_place" in key), "direct call")
                fields.append((pos, kind, add, key))
            for r in selected.pop(sym):
                S["check_template"](r, raw, fields)
                off = r["source_body_offset"]
                require(r["start"] not in records and r["dependency"] == "rust-alloc" and
                        digest(raw) == r["source_body_sha256"] and archive[off:off+len(raw)] == raw, "source")
                records[r["start"]] = r, raw, fields
    require(not selected and len(records) == 74, "clone census")
    return records, payloads, dict(census_sha256=digest(census), bodies_sha256=digest(archive))


def field(instructions):
    offsets = {int(d, 16) for _, _, op in instructions if op.startswith("movzwl ") and "%rsp" not in op
               for d in re.findall(r"(?<!-)0x([0-9a-f]+)\(", op)}
    return max(offsets) if offsets else None


def sibling_data(rows, payloads, body, frames, fixed, tmp):
    needed = {name for r, _, fields in rows.values() if r["source_symbol"].startswith(RECURSE)
              for _, kind, _, name in fields if kind == 2}
    outer, = payloads.keys() - needed
    inner, = [n for n in needed if "/btree/map.rs:" in n]
    lookup = {v: n for n in needed for v in payloads[n]["candidates"]}
    require(len(needed) == 7 and inner.endswith("/map.rs:269:63") and outer.endswith("/map.rs:306:46") and
            payloads[inner]["size"] == payloads[outer]["size"] == 24 and
            [a + 24 for a in payloads[inner]["candidates"]] == payloads[outer]["candidates"],
            "map Locations adjacency")
    candidates, groups = [], {}
    for va, end in frames.items():
        if va in rows or not 500 <= end - va <= 4096 or not any(abs(va - w) < RADIUS for w in rows):
            continue
        raw = body(va)
        i = -1
        while True:
            i = raw.find(b"\xe8", i + 1)
            if i < 0 or i + 5 > len(raw):
                break
            if i + 5 + struct.unpack_from("<i", raw, i + 1)[0] == 0:
                candidates.append(va)
                break
    required = {value for key, value in fixed.items() if key.endswith(
        ("5panic", "13unwrap_failed", "16panic_in_cleanup", "18handle_alloc_error", "_rjem_malloc"))}
    require(len(required) == 5, "panic and allocator slots")
    for va, (direct, indirect, loads) in D["disassemble"](candidates, body, tmp):
        if va not in direct or not required <= indirect.keys():
            continue
        refs = [(pc, address, lookup[address]) for pc, address in loads if address in lookup]
        if any(not n.endswith("/btree/node.rs:670:9") for n in needed - {t[2] for t in refs}):
            continue
        bindings = {}
        for pc, address, key in refs:
            require(bindings.setdefault(key, address) == address, "data conflict")
        addr = bindings[inner] + 24
        bindings[outer] = addr
        groups[va] = dict(bindings=bindings, sha256=digest(body(va)), calls=direct[va], loads=refs)
    return groups


def drops(rows, body, frames, fixed, tmp):
    path = J["HERE"]
    listing = (path / "finite-comparison.json").read_bytes()
    report = json.loads(listing)
    archive = (path / "finite-code.bin").read_bytes()
    require(report["target_sha256"] == S["TARGET"] and digest(archive) == report["linked_sha256"],
            "drop archive")
    starts = {int(r["id"].rsplit("-", 1)[1], 16): r for r in report["records"]
              if r["length"] in (139, 196) and r["source_symbol"].startswith(J["MAP"])}
    routed = {}
    for va, r in starts.items():
        helper = r["binding"]
        require(va not in rows and helper not in rows and str(helper) in report["iterators"], "iterator")
        code = archive[r["offset"]:r["offset"] + r["length"]]
        require(va in frames and code == body(va) and digest(code) == r["sha256"], "drop extent")
        for pos, kind, addend, name in r["fields"]:
            if name.startswith(J["NEXT"]):
                require(kind == 4 and addend == -4 and
                        va + pos + 4 + struct.unpack_from("<i", code, pos)[0] == helper, "drop call")
                routed[va] = helper
    require(starts.keys() == routed.keys(), "drop to iterator edge")
    free = fixed["_rjem_sdallocx"]
    unwrap, = [v for n, v in fixed.items() if n.endswith("13unwrap_failed")]
    inline = set()
    for va, end in frames.items():
        if va in rows or not 700 <= end - va <= 900 or not any(abs(va - w) < RADIUS for w in rows):
            continue
        raw = body(va)
        if raw[-10:-8] == b"\xff\x15" and end - 4 + struct.unpack_from("<i", raw, len(raw) - 8)[0] == unwrap:
            inline.add(va)
    result = {}
    lengths = {}
    items = [(v, body(v)) for v in sorted(set(routed.values()) | inline)]
    for va, ins in L["decode"](tmp, items):
        if va in inline:
            refs = [(p, va + p + len(b) + struct.unpack("<i", b[-4:])[0])
                    for p, b, op in ins if "%rip" in op and len(b) in (6, 7)]
            free_sites = [p for p, value in refs if value == free]
            if len(free_sites) != 4 or refs[-1][1] != unwrap:
                continue
            result[va] = dict(length_field=field(ins), length=len(body(va)), sha256=digest(body(va)),
                              free_sites=free_sites, unwrap=refs[-1][0])
        else:
            lengths[va] = field(ins)
    for va, it in routed.items():
        result[va] = dict(length_field=lengths[it], length=len(body(va)), sha256=digest(body(va)),
                          iterator=it, iterator_sha256=digest(body(it)))
    return result, digest(listing)


def generate(deps, cc):
    node = S["NODE"].read_bytes()
    require(digest(node) == S["TARGET"], "node #115")
    wrapper = A["rallocx_wrapper"](deps, cc)
    fixed, allocator, _, frames, body, read = V["target"](node, wrapper)
    std, thin = [json.loads((U[k] / "census.json").read_bytes()) for k in ("STD", "THIN")]
    resolver = U["Resolver"](node, U["anchor_table"](std, thin), read, fixed["_Unwind_Resume"])
    for name, value in fixed.items():
        if name.startswith("_rjem_"):
            resolver.slots[name].append(value)
    chain = P["O"]["error_chain"](std, node, resolver)
    rows, payloads, sources = definitions(deps, resolver, fixed)
    with tempfile.TemporaryDirectory() as tmp:
        groups = sibling_data(rows, payloads, body, frames, fixed, Path(tmp))
        candidates, prior = drops(rows, body, frames, fixed, Path(tmp))
        members = [(v, raw) for v, (r, raw, _) in sorted(rows.items()) if r["source_symbol"].startswith(RECURSE)]
        lengths = {v: field(ins) for v, ins in L["decode"](Path(tmp), members)}
    require(len(lengths) == 55 and all(lengths.values()) and rows.keys().isdisjoint(groups)
            and rows.keys().isdisjoint(candidates), "clone evidence partition")
    options, clusters = {}, {}
    for va in sorted(rows):
        nearby = sorted(v for v in groups if abs(v - va) < RADIUS)
        full = [groups[w]["bindings"] for w in nearby if groups[w]["bindings"].keys() == payloads.keys()]
        require(full and all(all(full[0][name] == value for name, value in groups[w]["bindings"].items())
                             for w in nearby), "sibling disagreement")
        key = nearby[0]
        clusters[key] = dict(witnesses=nearby, bindings=full[0])
        if va in lengths:
            choices = [v for v, item in candidates.items() if abs(v - va) < RADIUS
                       and item["length_field"] == lengths[va]]
        else:
            choices = nearby + [v for v in lengths if abs(v - va) < RADIUS]
        require(choices and len(choices) == len(set(choices)), "helper candidates")
        options[va] = key, sorted(choices)
    require(len(clusters) == 4, "layout groups")
    # All candidate VAs and payloads are frozen before the first measured comparison.
    metadata = dict(target_sha256=S["TARGET"], sources=sources, wrapper_sha256=digest(wrapper),
                    fixed_bindings=fixed, allocator_helpers=allocator, allocation_chain=chain,
                    external_anchors=resolver.used, payloads=payloads, clusters=clusters,
                    sibling_witnesses=groups, drop_listing_sha256=prior, drop_witnesses=candidates)
    answers = {}
    for mode in ("linked", "finite"):
        archive, records, misses = bytearray(), [], []
        for va, (cluster, choices) in options.items():
            if (mode == "linked") != (len(choices) == 1):
                continue
            row, raw, fields = rows[va]
            symbol = row["source_symbol"]
            helper, = {n for _, k, _, n in fields if k == 4 and n not in fixed and n != symbol}
            require((helper.startswith(RECURSE) and va not in lengths) or
                    ("drop_in_place" in helper and va in lengths and any(f[3] == symbol for f in fields)),
                    "callee role")

            def place(binding, region=cluster, own=va):
                return U["place"](raw, fields, va, {**fixed, **clusters[region]["bindings"],
                                                   symbol: own, helper: binding})

            trials = {place(v): v for v in choices}
            target = read(row)
            require(len(trials) == len(choices) and target in trials, row["id"] + " missing")
            value = trials[target]
            linked = place(value)
            if va not in lengths and value in groups and groups[value]["bindings"].keys() != payloads.keys():
                misses.append(dict(id=row["id"], helper=value,
                                   missing=sorted(payloads.keys() - groups[value]["bindings"].keys())))
            alternative = next((v for v in choices if v != value), value + 1)
            wrong = place(alternative)
            other_group = next(w for w in clusters if w != cluster)
            bad_data = place(value, other_group)
            before = sum(a == b for a, b in zip(raw, target))
            require(target == linked and target not in (wrong, bad_data) and before == row["raw_equal_bytes"],
                    "unmasked comparison and controls")
            rec = dict(id=row["id"], dependency=row["dependency"], source_symbol=symbol,
                       source_sha256=digest(raw), sha256=digest(linked), length=len(linked),
                       before_raw_equal_bytes=before, fields=fields, offset=len(archive), cluster=cluster,
                       helper=helper, candidates=choices, binding=value, wrong_binding=alternative,
                       wrong_binding_mismatches=sum(a != b for a, b in zip(wrong, target)),
                       wrong_cluster=other_group, wrong_data_mismatches=sum(a != b for a, b in zip(bad_data, target)))
            if va in lengths:
                bad = place(value, own=va + 1)
                require(target != bad, "recursive control")
                rec.update(length_field=lengths[va], wrong_recursion_mismatches=sum(a != b for a, b in zip(bad, target)))
            records.append(rec)
            archive.extend(linked)
        report = dict(target_sha256=S["TARGET"], mode=mode, records=records,
                      strict_wrapper_misses=misses, linked_sha256=digest(archive), bytes=len(archive),
                      raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records))
        if mode == "linked":
            report.update(metadata)
        else:
            report["witness_report_sha256"] = digest(answers["linked-comparison.json"])
        answers[mode + "-code.bin"] = bytes(archive)
        answers[mode + "-comparison.json"] = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()
    return answers


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deps", type=Path, help="saved collection census build artifacts")
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        deps = args.deps or C["rebuild_harness"](Path(tmp))
        result = generate(deps.resolve(), args.cc)
    for name, raw in result.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(raw)
        else:
            require((HERE / name).read_bytes() == raw, f"{name} differs")
        print(digest(raw), name)


if __name__ == "__main__":
    main()
