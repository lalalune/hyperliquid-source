"""Follow node #115 map lookups and representation switches through their linked search bodies."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import runpy
import struct

HERE = Path(__file__).resolve().parent
direct = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-map-demotion/verify.py"))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, require

bucket, search = direct["bucket"], direct["search"]
source, linked, sha = direct["source"], direct["linked"], direct["sha"]
method, matches = direct["method"], direct["matches"]
PREFIX = "_ZN12node115_base6l1_map18L1Map$LT$K$C$V$GT$"
METHODS = {"GET": "get", "MUT": "get_mut", "ENTRY": "entry", "INSERT": "insert"}


def inputs(directory, crate="demote", pattern="demote.demote.*rcgu.o", extra=0):
    objects, roots = {}, {}
    for path in sorted(directory.glob(pattern)):
        build = bucket["Build"](path.read_bytes())
        for name, section, offset in build.symbols:
            if not section:
                continue
            objects[name] = build, section, offset
            match = re.fullmatch(f"_ZN{len(crate)}{crate}" + r"7(CASE\d{3})\d+(GET|MUT|ENTRY|INSERT)17h[0-9a-f]+E", name)
            if not match:
                continue
            (pos, kind, addend, (label, dest, value)), = build.operands(section)
            require((offset, 1, 0, 0) == (pos, kind, addend, value), "method pointer")
            symbol = bucket["code_symbol"](build, label, dest)
            require(symbol.startswith(PREFIX) and method(symbol) == METHODS[match[2]], "wrong method")
            key = match[1] + match[2]
            require(key not in roots, "duplicate pointer")
            roots[key] = symbol
    require(len(roots) == 724 + extra, "missing layout probes")
    return objects, roots


def insertion_data(image, owner, sec, value, dest):
    if sec.startswith(".rodata"):
        literal = owner.data[sec][value:]
        require(literal == b"Out of bounds access" == bucket["read_at"](image, dest, 20), "bounds message")
        return dict(literal=literal.decode())
    require(sec.startswith(".data.rel.ro"), "bounds data")
    size, line, col = struct.unpack_from("<QII", owner.data[sec], value + 8)
    (idx, kind, add, (_, path, ptr)), = owner.operands(sec)
    require((idx, kind) == (value, 1), "path relocation")
    require(owner.data[path][ptr + add:ptr + add + size].endswith(b"src/l1_map.rs"), "source file")
    loc = image.location(dest, image.relative())
    require(loc == ("base/src/l1_map/entry.rs", 64, 17), "target file and coordinates")
    return dict(location=loc, source_location=["l1_map.rs", line, col])


def pick(image, objects, roots, slot, start, target, candidates):
    good = []
    for layout in sorted(candidates):
        name = roots[layout]
        body, fields = source(objects, name)
        if len(body) != len(target) or not compare(body, target, fields)["relocation_qualified"]:
            continue
        edges = direct["calls"](image, objects, slot, name, start, target, insertion_data)
        require(len(edges) == len(fields), "unbound relocation")
        agree = [method(e["symbol"]) for e in edges if matches(e)]
        if method(name) == "insert":
            if not {"entry", "insert_entry"}.issubset(agree):
                continue
            require(sum("location" in e or "literal" in e for e in edges) == 2, "bounds operands")
        elif "binary_search_by" not in agree:
            continue
        good.append((len(agree), layout, edges))
    if good:
        _, layout, edges = min(good, key=lambda item: (-item[0], item[1]))
        return layout, edges, [key for _, key, _ in good]


def controls(image, objects, roots, slot, rows):
    anchor = search["check_entry"](image)
    addr = anchor["start"]
    row = rows[addr]
    require(row["layout"] == "CASE016ENTRY", "u64 pair")
    body, fields = source(objects, row["symbol"])
    for pos in [0x2dbafbf + 3 - addr, 0x2dbb0fc + 4 - addr]:
        changed = bytearray(linked(image, addr))
        changed[pos] ^= 1
        require(not compare(body, changed, fields)["relocation_qualified"], "size test")
    pos = anchor["call"] + 1 - addr
    changed = bytearray(linked(image, addr))
    struct.pack_into("<i", changed, pos, 0x24cacc0 - addr - pos - 4)
    require(compare(body, changed, fields)["relocation_qualified"], "masked call")
    require(not pick(image, objects, roots, slot, addr, changed, [row["layout"]]), "wrong search")
    print("Rejected changed thresholds and a redirected search that passed the byte comparison.")
    for row in rows.values():
        if row["method"] in ("get", "get_mut"):
            require({key[7:] for key in row["compatible"]} == {"GET", "MUT"}, "lookup ambiguity")
        if row["method"] != "insert":
            continue
        edge, = [e for e in row["bindings"] if matches(e) and method(e["symbol"]) == "entry"]
        entry = rows[edge["destination"]]
        require(row["layout"][:-6] + "ENTRY" in entry["compatible"], "inconsistent entry layout")
    print("Insertion calls reach entry functions with the same accepted layout.")


EXPECTED_VALIDATION_TXT_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'Build c', 'Rejected changed thresholds and a redirected search that passed the byte comparison.', 'Insertion calls reach entry functions with the same accepted layout.', "Integrated functions {'get': 17, 'entry': 82, 'insert': 2} 91940 bytes", "Direct alloc bodies {'binary_search_by': 61, 'from_iter': 70, 'insert_entry': 2}", '158 new, 76 rechecked, 163190 bytes total.', 'Build d', 'Rejected changed thresholds and a redirected search that passed the byte comparison.', 'Insertion calls reach entry functions with the same accepted layout.', "Integrated functions {'get': 17, 'entry': 82, 'insert': 2} 91940 bytes", "Direct alloc bodies {'binary_search_by': 61, 'from_iter': 70, 'insert_entry': 2}", '158 new, 76 rechecked, 163190 bytes total.', '     Running tests/map_search.rs (offline)', '', 'running 4 tests', 'test direct_removal_demotes_before_the_next_entry_lookup ... ok', 'test tree_miss_also_rechecks_the_length_but_occupied_removal_does_not ... ok', 'test insertion_returns_previous_values_across_both_switches ... ok', 'test hit_and_insertion_point_across_every_split ... ok', '', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.46s']

def validation_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_TXT_EXACT else 'validation.txt'


def verify(image, objects, roots):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    slot = search["memcmp_slot"](image)
    by_size = defaultdict(list)
    for layout, name in roots.items():
        body, fields = source(objects, name)
        require(all(f["offset"] >= 4 for f in fields), "masked prefix")
        by_size[len(body), body[:4]].append(layout)
    rows, code = {}, bytearray()

    def add(start, symbol, dependency, **kwargs):
        target = linked(image, start)
        body, fields = source(objects, symbol)
        result = compare(body, target, fields)
        require(start not in rows and len(target) == len(body) and result["relocation_qualified"], "extent")
        rows[start] = dict(start=start, end=start + len(body), symbol=symbol, method=method(symbol),
                           dependency=dependency, source_offset=len(code), source_body_sha256=sha(body),
                           target_body_sha256=sha(target), relocations=fields, comparison=result, **kwargs)
        code.extend(body)

    base, text = image.text_bytes()
    for start in image.starts:
        end = image.fde_ends[start]
        if not base <= start < end <= base + len(text):
            continue
        candidates = by_size.get((end - start, text[start - base:start - base + 4]))
        if not candidates:
            continue
        choice = pick(image, objects, roots, slot, start, linked(image, start), candidates)
        if choice:
            layout, edges, compatible = choice
            add(start, roots[layout], None, layout=layout, compatible=compatible, bindings=edges)
    controls(image, objects, roots, slot, rows)
    print("Integrated functions", dict(Counter(r["method"] for r in rows.values())), len(code), "bytes")
    helpers = defaultdict(list)
    for start, row in rows.items():
        for e in row["bindings"]:
            if not matches(e):
                continue
            name = e["symbol"]
            if name.startswith("_ZN5alloc") or "alloc..vec..spec_from_iter..SpecFromIter" in name:
                helpers[e["destination"]].append(dict(parent=start, offset=e["offset"], symbol=name))
    for addr, refs in sorted(helpers.items()):
        name = refs[0]["symbol"]
        require(all(source(objects, name) == source(objects, ref["symbol"]) for ref in refs),
                "conflicting helper bytes")
        if method(name) == "binary_search_by":
            build, section, _ = objects[name]
            for _, kind, addend, (label, _, _) in build.operands(section):
                require((kind, addend, label) == (9, -4, "memcmp"), "search import symbol")
            _, fields = source(objects, name)
            require(search["bindings_ok"](addr, linked(image, addr), fields, slot), "search GOT")
        add(addr, name, "rust-alloc", parents=refs)
    print("Direct alloc bodies", dict(Counter(rows[a]["method"] for a in helpers)))
    registry = json.loads((HERE.parents[1] / "byte-windows.json").read_bytes())
    old = {w["start"]: w for w in registry["windows"] if w["target"] == "node115"
           and w["evidence"] != str((HERE / "records.json").relative_to(HERE.parents[2]))}
    records, rechecked = [], []
    for addr, row in sorted(rows.items()):
        if addr in old:
            require(old[addr]["end"] == row["end"] and old[addr]["target_body_sha256"]
                    == row["target_body_sha256"], "existing interval")
            rechecked.append(dict(row, prior_id=old[addr]["id"]))
        else:
            records.append(row)
    print(f"{len(records)} new, {len(rechecked)} rechecked, {len(code)} bytes total.")
    return dict(target_sha256=SHA256, records=records, rechecked=rechecked), code


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    doc, code = verify(load_image(), *inputs(args.directory))
    for filename, content in [("records.json", json.dumps(doc, indent=2) + "\n"),
                              ("rebuilt.hex", code.hex() + "\n")]:
        path = HERE / filename
        if args.save:
            path.write_text(content)
        else:
            require(path.read_text() == content, f"changed {filename}")
