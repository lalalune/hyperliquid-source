"""Match node #115 scalar floating-point insertion and both storage transitions."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
wide = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-map-wide/verify.py"))
promotion = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-map-promotion/verify.py"))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, require

lookup, shared = promotion["v"], promotion["shared"]
bucket, direct, op = promotion["bucket"], promotion["direct"], promotion["operation"]
linked, source, sha, matches = wide["linked"], wide["source"], wide["sha"], wide["matches"]
# Caller FDE, final scalar transfer or calculation, call site.
CALLERS = {
    0x2dbeb50: (0x296a390, 0x296c1de, "f20f5ec2", 0x296c1f2),
    0x2dc13a0: (0x2c69d40, 0x2c6a110, "f20f10842428010000", 0x2c6a119),
    0x4dcf640: (0x55f5e90, 0x55f6260, "f20f10842428010000", 0x55f6269),
}
OPEN = {0x24465c0, 0x51db960, 0x236bbf0}


def context(image):
    for dest, (a, pc, value, call) in CALLERS.items():
        _, end = image.exact_fde(a)
        require(a < pc < call < end-5, "caller")
        data = bytes.fromhex(value)
        require(shared["read_at"](image, pc, len(data)) == data, "scalar")
        require(shared["read_at"](image, call, 5) == b"\xe8" + struct.pack("<i", dest-call-5), "insert")


def inputs(folder):
    objects, roots = {}, {}
    for path in sorted(folder.glob("driver.values.*.rcgu.o")):
        b = bucket["Build"](path.read_bytes())
        for name, sec, pos in b.symbols:
            if not sec:
                continue
            objects[name] = b, sec, pos
            for key in ("INTEGER", "FLOAT"):
                if name.startswith(f"_ZN6values{len(key)}{key}17h"):
                    (p, k, add, (label, section, val)), = b.operands(sec)
                    require((p, k, add, val) == (pos, 1, 0, 0), "method pointer")
                    root = bucket["code_symbol"](b, label, section)
                    require(root.startswith(lookup["PREFIX"] + "6insert17h"), "insert root")
                    roots[key] = root
    return objects, roots


def secondary(image, objects, addr, name, target):
    if op(name) in ("insert_mut", "insert_entry"):
        b, sec, _ = objects[name]
        edges = shared["resolve"](image, objects, b, name, addr, target, defaultdict(list))
        for edge, (_, _, _, (label, section, _)) in zip(edges, b.operands(sec), strict=True):
            if matches(edge):
                edge["symbol"] = bucket["code_symbol"](b, label, section)
        return edges
    if op(name) == "Vec::from_iter":
        b, sec, _ = objects[name]
        edges = []
        for pos, k, add, (label, section, _) in b.operands(sec):
            require(add == -4 and k in (4, 9), "relative address")
            dest = addr + pos + 4 + struct.unpack_from("<i", target, pos)[0]
            key = bucket["code_symbol"](b, label, section)
            edge = dict(offset=pos, kind=k, destination=dest, symbol=key)
            if k == 9:
                fixed = {**shared["FIXED"], "12handle_error": 0x141e264}
                expected, = [v for s, v in fixed.items() if key.endswith(s)]
                require(image.relative().get(dest) == expected, "allocation binding")
                edge["resolved"] = expected
            elif key == "_Unwind_Resume":
                require(bucket["plt_import"](image, dest) == key, "unwind")
            else:
                child, fields = source(objects, key)
                actual = linked(image, dest)
                require(len(child) == len(actual), "iterator extent")
                edge.update(target_size=len(actual), source_size=len(child), source_hash=sha(child),
                            target_hash=sha(actual), comparison=compare(child, actual, fields))
            edges.append(edge)
        return edges
    return promotion["promotion_edges"](image, objects, addr, name, target)


EXPECTED_VALIDATION_TXT_EXACT = ['float-c', '3 inserts, 3270 bytes, 3121 raw', 'Level 1 reproduced 14 distinct helpers', 'Level 2 reproduced 15 distinct helpers', 'Rejected integer ABI, 6 caller changes, 17 opcodes, 144 redirects.', '15 new, 17 rechecked, 20911 bytes total.', 'float-d', '3 inserts, 3270 bytes, 3121 raw', 'Level 1 reproduced 14 distinct helpers', 'Level 2 reproduced 15 distinct helpers', 'Rejected integer ABI, 6 caller changes, 17 opcodes, 144 redirects.', '15 new, 17 rechecked, 20911 bytes total.', '     Running tests/map_search.rs (work/foundation-wave20-integrated/test-liner/debug/deps/map_search-a77c6f49b16b0297)', '', 'running 5 tests', 'test insert_moves_float_bits_without_normalizing_the_value ... ok', 'test direct_removal_demotes_before_the_next_entry_lookup ... ok', 'test tree_miss_also_rechecks_the_length_but_occupied_removal_does_not ... ok', 'test insertion_returns_previous_values_across_both_switches ... ok', 'test hit_and_insertion_point_across_every_split ... ok', '', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.23s']

def validation_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_TXT_EXACT else 'validation.txt'


def verify(image, objects, roots):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    context(image)
    rows, code, unresolved = {}, bytearray(), set()
    slot = lookup["search"]["memcmp_slot"](image)

    def add(a, name, edges, **kwargs):
        body, fields = source(objects, name)
        target = linked(image, a)
        metrics = compare(body, target, fields)
        require(metrics["relocation_qualified"], "parent or helper")
        if edges is not None:
            wide["controls"](body, fields, target, a, edges)
        dep = None if a in CALLERS else ("rust-core" if name.startswith("_ZN4core") else "rust-alloc")
        require(not dep or name.startswith(("_ZN4core", "_ZN5alloc")) or "alloc.." in name, "owner")
        rows[a] = dict(start=a, end=a+len(target), symbol=name, dependency=dep, method=op(name),
                       source_offset=len(code), source_body_sha256=sha(body), target_body_sha256=sha(target),
                       relocations=fields, comparison=metrics, bindings=edges, **kwargs)
        code.extend(body)

    def follow(parent, edges, refs):
        for edge in edges:
            if "target_size" not in edge:
                continue
            addr = edge.get("resolved", edge["destination"])
            if not matches(edge):
                require(addr in OPEN, f"unexpected mismatch {addr:#x}")
                unresolved.add(addr)
                continue
            refs[addr].append(dict(parent=parent, offset=edge["offset"], symbol=edge["symbol"]))

    refs = defaultdict(list)
    for a, (caller, pc, _, call) in CALLERS.items():
        name, target = roots["FLOAT"], linked(image, a)
        wrong, fields = source(objects, roots["INTEGER"])
        require(len(wrong) != len(target) or not compare(wrong, target, fields)["relocation_qualified"],
                "integer control")
        edges = direct["calls"](image, objects, slot, name, a, target, lookup["insertion_data"])
        require({op(e["symbol"]) for e in edges if matches(e)} ==
                {"Vec::from_iter", "binary_search_by", "BTreeMap::from_iter", "insert_mut", "insert_entry"},
                "storage transitions")
        add(a, name, edges, caller=caller, scalar=pc, call=call)
        follow(a, edges, refs)
    print(f"{len(rows)} inserts, {len(code)} bytes, {sum(r['comparison']['raw_equal_bytes'] for r in rows.values())} raw")

    for level in (1, 2):
        following = defaultdict(list)
        for a, parents in sorted(refs.items()):
            name = parents[0]["symbol"]
            require(all(source(objects, name) == source(objects, p["symbol"]) for p in parents), "shared body")
            if a in rows:
                rows[a]["parents"].extend(parents)
                continue
            edges = None
            if level == 1:
                edges = secondary(image, objects, a, name, linked(image, a))
                follow(a, edges, following)
            add(a, name, edges, parents=parents)
        print(f"Level {level} reproduced {len(refs)} distinct helpers")
        refs = following
    require(unresolved == OPEN, "review unequal targets")
    image.blob = bytearray(image.blob)
    for _, pc, _, call in CALLERS.values():
        for field, cause in ((pc, "scalar"), (call+1, "insert")):
            at = image.offset(field)
            image.blob[at] ^= 1
            try:
                context(image)
            except ValueError as exc:
                require(str(exc) == cause, "wrong mutation")
            else:
                raise ValueError("accepted caller mutation")
            finally:
                image.blob[at] ^= 1
    checks = [r["bindings"] for r in rows.values() if r["bindings"] is not None]
    print(f"Rejected integer ABI, 6 caller changes, {len(checks)} opcodes, {sum(map(len, checks))} redirects.")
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
