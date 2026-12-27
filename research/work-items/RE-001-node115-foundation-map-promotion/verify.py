"""Check node #115 promotion from sorted deque to tree using the library build."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
lookup = HERE.parent / "RE-001-node115-foundation-map-lookup"
v = runpy.run_path(str(lookup / "verify.py"))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, require

direct, bucket = v["direct"], v["bucket"]
source, linked, sha = v["source"], v["linked"], v["sha"]
method, matches = v["method"], v["matches"]
shared = direct["removal"]["shared"]


def operation(symbol):
    if "insertion_sort_shift_left" in symbol:
        return "insertion_sort_shift_left"
    if "driftsort_main" in symbol:
        return "driftsort_main"
    if "alloc..vec..spec_from_iter" in symbol:
        return "Vec::from_iter"
    if "BTreeMap" in symbol and method(symbol) == "from_iter":
        return "BTreeMap::from_iter"
    return method(symbol)


def parent_edges(image, objects, roots, slot, old):
    start = old["start"]
    target = linked(image, start)
    require(sha(target) == old["target_body_sha256"] and len(target) == old["end"] - start, "parent")
    op = "insert_mut" if old["method"] == "insert" else "BTreeMap::from_iter"
    options = []
    for layout in old["compatible"]:
        symbol = roots[layout]
        body, masks = source(objects, symbol)
        if len(body) != len(target) or not compare(body, target, masks)["relocation_qualified"]:
            continue
        edges = direct["calls"](image, objects, slot, symbol, start, target, v["insertion_data"])
        success = [operation(e["symbol"]) for e in edges if matches(e)]
        if op == "insert_mut":
            if not {"entry", "insert_entry"}.issubset(success):
                continue
        elif "binary_search_by" not in success:
            continue
        edge, = [e for e in edges if "symbol" in e and operation(e["symbol"]) == op]
        _, = [b for b in old["bindings"] if b["offset"] == edge["offset"]
              and b["destination"] == edge["destination"] and operation(b["symbol"]) == op]
        options.append((matches(edge), len(success), layout, edge))
    require(options, "no parent match")
    _, _, layout, edge = min(options, key=lambda r: (-r[0], -r[1], r[2]))
    return dict(parent=start, layout=layout, parent_symbol=roots[layout], **edge)


def promotion_edges(image, objects, start, name, target):
    build, sec, _ = objects[name]
    result = []
    for pos, kind, add, (label, section, _) in build.operands(sec):
        require(kind in (4, 9) and add == -4, "relative operand")
        dest = start + pos + 4 + struct.unpack_from("<i", target, pos)[0]
        edge = dict(offset=pos, kind=kind, destination=dest)
        key = bucket["code_symbol"](build, label, section)
        if kind == 9:
            dest = image.relative()[dest]
            edge["resolved"] = dest
        if label == "_Unwind_Resume":
            require(kind == 4 and bucket["plt_import"](image, dest) == label, "unwind binding")
            edge["import"] = label
        elif key not in objects:
            fixed, = [value for suffix, value in shared["FIXED"].items() if key.endswith(suffix)]
            require(kind == 9 and dest == fixed, "allocator or error GOT")
            edge["symbol"] = key
        else:
            code, fields = source(objects, key)
            require(kind == 4 or operation(key) == "driftsort_main", "unexpected indirect call")
            other = linked(image, dest)
            edge.update(symbol=key, operation=operation(key), target_size=len(other), target_hash=sha(other),
                        source_size=len(code), source_hash=sha(code))
            if len(code) == len(other):
                edge["comparison"] = compare(code, other, fields)
        result.append(edge)
    return result


def controls(image, objects, rows):
    start = 0x23a6350
    row = rows[start]
    require([r["parent"] for r in row["parents"]] == [0x2dbaf90], "entry call")
    name = row["symbol"]
    body, fields = source(objects, name)
    target = linked(image, start)

    def validate(data):
        edges = promotion_edges(image, objects, start, name, data)
        small, = [e for e in edges if e.get("operation") == "insertion_sort_shift_left"]
        large, = [e for e in edges if e.get("operation") == "driftsort_main"]
        require(matches(small) and small["destination"] == 0x26c6b90, "small sort")
        require(large["resolved"] == 0x36fdd80 and large["destination"] == 0x64e53b0, "large sort")

    validate(target)
    changed = bytearray(target)
    changed[0] ^= 1
    require(not compare(body, changed, fields)["relocation_qualified"], "opcode control")
    for pos, dest, reason in [(304, 0x2344480, "small sort"), (344, 0x64df480, "large sort")]:
        changed = bytearray(target)
        struct.pack_into("<i", changed, pos, dest - start - pos - 4)
        require(compare(body, changed, fields)["relocation_qualified"], "displacement field")
        try:
            validate(changed)
        except ValueError as e:
            require(str(e) == reason, f"unexpected redirect failure: {e}")
        else:
            raise ValueError(f"accepted redirected {reason}")
    print("Rejected a changed opcode, redirected short-sort call and redirected large-sort GOT slot.")


EXPECTED_VALIDATION_TXT_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'Replay c', '84 matched collection targets, 8 calls requiring additional layouts', 'Rejected a changed opcode, redirected short-sort call and redirected large-sort GOT slot.', 'First level 84 35141 bytes', "Second level {'bulk_push': 31, 'insertion_sort_shift_left': 58, 'driftsort_main': 30, 'Vec::from_iter': 23}", '139 new, 87 rechecked, 145035 bytes total.', 'Replay d', '84 matched collection targets, 8 calls requiring additional layouts', 'Rejected a changed opcode, redirected short-sort call and redirected large-sort GOT slot.', 'First level 84 35141 bytes', "Second level {'bulk_push': 31, 'insertion_sort_shift_left': 58, 'driftsort_main': 30, 'Vec::from_iter': 23}", '139 new, 87 rechecked, 145035 bytes total.', 'Checking lookup baseline', 'Rejected changed thresholds and a redirected search that passed the byte comparison.', 'Insertion calls reach entry functions with the same accepted layout.', "Integrated functions {'get': 17, 'entry': 82, 'insert': 2} 91940 bytes", "Direct alloc bodies {'binary_search_by': 61, 'from_iter': 70, 'insert_entry': 2}", '158 new, 76 rechecked, 163190 bytes total.', '     Running tests/map_search.rs (src/node115-base/target/debug/deps/map_search-a77c6f49b16b0297)', '', 'running 4 tests', 'test direct_removal_demotes_before_the_next_entry_lookup ... ok', 'test tree_miss_also_rechecks_the_length_but_occupied_removal_does_not ... ok', 'test insertion_returns_previous_values_across_both_switches ... ok', 'test hit_and_insertion_point_across_every_split ... ok', '', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.26s', '']

def validation_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_TXT_EXACT else 'validation.txt'


def verify(image, objects, roots):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    old = json.loads((lookup / "records.json").read_bytes())
    require(old["target_sha256"] == SHA256, "parent digest")
    slot = v["search"]["memcmp_slot"](image)
    calls = defaultdict(list)
    misses = []
    for row in old["records"] + old["rechecked"]:
        if row["dependency"] or row["method"] not in ("entry", "insert"):
            continue
        ref = parent_edges(image, objects, roots, slot, row)
        if matches(ref):
            calls[ref["destination"]].append(ref)
        else:
            pos, = ref["comparison"]["non_relocation_difference_offsets"]
            original = source(objects, ref["symbol"])[0]
            target = linked(image, ref["destination"])
            require((original[pos], target[pos]) in ((2, 0), (2, 1)), "discriminant")
            misses.append(dict(ref, source_byte=original[pos], target_byte=target[pos]))
            alternatives = sorted(k for k in roots if int(k[4:7]) >= 181)
            replacement = parent_edges(image, objects, roots, slot, dict(row, compatible=alternatives))
            require(matches(replacement) and replacement["destination"] == ref["destination"], "layout")
            calls[replacement["destination"]].append(replacement)
    require(len(misses) == 8 and len(calls) == 84, "promotion set")
    print(len(calls), "matched collection targets,", len(misses), "calls requiring additional layouts")
    rows, code = {}, bytearray()

    def add(start, symbol, dependency, **kwargs):
        target = linked(image, start)
        body, fields = source(objects, symbol)
        result = compare(body, target, fields)
        require(start not in rows and len(target) == len(body) and result["relocation_qualified"], "body")
        rows[start] = dict(start=start, end=start + len(body), symbol=symbol, method=operation(symbol),
                           dependency=dependency, source_offset=len(code), source_body_sha256=sha(body),
                           target_body_sha256=sha(target), relocations=fields, comparison=result, **kwargs)
        code.extend(body)

    helpers = defaultdict(list)
    for start, refs in sorted(calls.items()):
        name = refs[0]["symbol"]
        target = linked(image, start)
        if operation(name) == "insert_mut":
            edges = shared["resolve"](image, objects, objects[name][0], name, start, target, defaultdict(list))
            require(start in (0x57ea150, 0x57eb470) and len(target) == 254, "deque helper")
        else:
            edges = promotion_edges(image, objects, start, name, target)
            for edge in edges:
                op = edge.get("operation")
                if op in ("insertion_sort_shift_left", "driftsort_main", "bulk_push", "Vec::from_iter") and matches(edge):
                    addr = edge.get("resolved", edge["destination"])
                    helpers[addr].append(dict(parent=start, offset=edge["offset"], symbol=edge["symbol"]))
            require(any(e.get("operation") == "insertion_sort_shift_left" and matches(e)
                        for e in edges), "small sort body")
        require(len(edges) == len(source(objects, name)[1]), "binding count")
        add(start, name, "rust-alloc", bindings=edges, parents=refs)
    controls(image, objects, rows)
    print("First level", len(rows), len(code), "bytes")
    for addr, refs in sorted(helpers.items()):
        name = refs[0]["symbol"]
        require(all(source(objects, name) == source(objects, ref["symbol"]) for ref in refs),
                "incompatible helpers")
        add(addr, name, "rust-core" if name.startswith("_ZN4core") else "rust-alloc", parents=refs)
    print("Second level", dict(Counter(rows[a]["method"] for a in helpers)))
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
    return dict(target_sha256=SHA256, records=records, rechecked=rechecked, initial_misses=misses), code


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    doc, code = verify(load_image(), *v["inputs"](args.directory, "look", "driver.look.*rcgu.o", extra=5))
    for filename, content in [("records.json", json.dumps(doc, indent=2) + "\n"),
                              ("rebuilt.hex", code.hex() + "\n")]:
        path = HERE / filename
        if args.save:
            path.write_text(content)
        else:
            require(path.read_text() == content, f"changed {filename}")
