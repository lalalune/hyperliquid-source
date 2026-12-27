"""Compare occupied removals, following the actual tree and deque callees on #115."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
shared = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-map-helpers/verify.py"))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, require

read_at, sha = shared["read_at"], shared["sha"]
bucket = shared["bucket"]
ROOTS = {
    0x2424fb0: ("K8_V21", 0x1d65350, 0x24e37f0),
    0x4da8a00: ("K8_V21", 0x4d35df0, 0x5811050),
    0x4da8ba0: ("K20_V8", 0x4d37be0, 0x580df70),
    0x4da8860: ("K84_V8", 0x4d366c0, 0x5817e50),
    0x4da86a0: ("K4B_V8B", 0x4d35b60, 0x58132d0),
}
FIXED = dict(shared["FIXED"], expect_failed=0x1680bd0)
METHODS = ("remove_entry", "remove_kv_tracking", "remove_leaf_kv", "merge_tracking_child_edge",
           "bulk_steal_left", "bulk_steal_right", "wrap_copy")


def inputs(directory):
    objects = {}
    for path in sorted(directory.glob("erase.erase.*rcgu.o")):
        owner = shared["common"]["Build"](path.read_bytes())
        for name, section, offset in owner.symbols:
            if section and name:
                objects[name] = owner, section, offset
    return objects


def root_symbol(objects, root):
    build, section, index = objects[root]
    (pos, kind, addend, (name, dest, value)), = build.operands(section)
    require((index, 1, 0, 0) == (pos, kind, addend, value), "method pointer")
    symbol = bucket["code_symbol"](build, name, dest)
    require(symbol.startswith("_ZN12node115_base6l1_map26OccupiedEntry")
            and "12remove_entry17h" in symbol, "occupied method")
    return symbol


def imports(image):
    slots = {}
    for addr, kind, addend, sym in image.relocations():
        if kind != 6 or addend != 0:
            continue
        record = image.named[".dynsym"]["address"] + sym * 24
        idx, = struct.unpack("<I", read_at(image, record, 4))
        symbol = read_at(image, image.named[".dynstr"]["address"] + idx, 8)
        if symbol.startswith((b"memcpy\0", b"memmove\0")):
            slots[addr] = symbol.split(b"\0")[0].decode()
    require(slots == {0x64df508: "memcpy", 0x64df568: "memmove"}, "GLOB_DAT")
    return slots


def data_binding(image, build, sec, index, dest):
    data = build.data[sec][index:]
    if sec.startswith(".rodata"):
        require(data and data == read_at(image, dest, len(data)), "changed literal")
        return dict(literal=data.decode())
    require(sec.startswith(".data.rel.ro") and len(data) == 24, "Location")
    (off, kind, addend, (_, path_sec, value)), = build.operands(sec)
    require((off, kind) == (index, 1), "path pointer")
    size, line, col = struct.unpack_from("<QII", data, 8)
    begin = value + addend
    path = build.data[path_sec][begin:begin + size]
    if path.endswith(b"src/l1_map.rs"):
        location = image.location(dest, image.relative())
        require(location == ("base/src/l1_map/entry.rs", 210, 39), "occupied Location")
        return dict(location=location, source_location=["l1_map.rs", line, col])
    return shared["data_binding"](image, dest, build, sec, index)


def trace(image, objects, slots, start, root, mutation=None):
    rows = {}

    def visit(addr, symbol):
        if addr in rows:
            require(rows[addr]["symbol"] == symbol, "conflicting callee")
            return
        build, section, offset = objects[symbol]
        source, masks = build.functions[symbol]
        _, end = image.exact_fde(addr)
        require(offset == 0 and end - addr == len(source), "callee size")
        target = read_at(image, addr, len(source))
        if mutation and mutation[0] == addr:
            target = bytearray(target)
            target[mutation[1]] ^= 1
        result = compare(source, target, masks)
        require(result["relocation_qualified"], "body mismatch")
        method, = [m for m in METHODS if "$" + str(len(m)) + m + "17h" in symbol]
        if addr != start:
            require(symbol.startswith("_ZN5alloc11collections"), "unexpected dependency")
        bindings = []
        rows[addr] = dict(start=addr, end=end, dependency=None if addr == start else "rust-alloc",
                          symbol=symbol, method=method, target_body_sha256=sha(target),
                          source_body_sha256=sha(source), comparison=result, relocations=masks,
                          bindings=bindings)
        for pos, kind, addend, (label, sec, value) in build.operands(section):
            require(addend == -4, "unexpected addend")
            dest = addr + pos + 4 + struct.unpack_from("<i", target, pos)[0]
            edge = dict(offset=pos, kind=kind, destination=dest)
            if kind == 2:
                owner = build
                if not sec:
                    owner, sec, value = objects[label]
                edge.update(data_binding(image, owner, sec, value, dest))
            elif kind == 9:
                edge["symbol"] = label
                if label in ("memcpy", "memmove"):
                    require(slots.get(dest) == label, "memory import")
                else:
                    fixed, = [v for k, v in FIXED.items() if label.endswith(k)]
                    require(image.relative().get(dest) == fixed, "GOT binding")
                    edge["resolved"] = fixed
            else:
                require(kind == 4 and target[pos - 1] == 0xe8, "direct call")
                callee = bucket["code_symbol"](build, label, sec)
                if addr == start:
                    expected = ROOTS[addr][1 if "remove_kv_tracking" in callee else 2]
                    require(dest == expected, "removal destination")
                visit(dest, callee)
                edge["method"] = rows[dest]["method"]
            bindings.append(edge)
        require([e["offset"] for e in bindings] == [f["offset"] for f in masks], "missing edge")

    visit(start, root_symbol(objects, root))
    require(Counter(r["method"] for r in rows.values()) == Counter(METHODS), "incomplete subtree")
    require(any(b.get("literal") == "occupied entry index" for b in rows[start]["bindings"]), "message")
    require(any("source_location" in b for b in rows[start]["bindings"]), "missing source Location")
    return rows


EXPECTED_VALIDATION_TXT_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'Build c', '0x2424fb0 K8_V21: 7 functions, 6157 bytes', '0x4da8a00 K8_V21: 7 functions, 6157 bytes', '0x4da8ba0 K20_V8: 7 functions, 6347 bytes', '0x4da8860 K84_V8: 7 functions, 6445 bytes', '0x4da86a0 K4B_V8B: 7 functions, 6472 bytes', 'Both four-byte array keys reproduce the same seven bodies.', 'Rejected three incompatible tree helpers and four mutations.', '18 new, 17 rechecked, 31578 bytes in all.', 'Build d', '0x2424fb0 K8_V21: 7 functions, 6157 bytes', '0x4da8a00 K8_V21: 7 functions, 6157 bytes', '0x4da8ba0 K20_V8: 7 functions, 6347 bytes', '0x4da8860 K84_V8: 7 functions, 6445 bytes', '0x4da86a0 K4B_V8B: 7 functions, 6472 bytes', 'Both four-byte array keys reproduce the same seven bodies.', 'Rejected three incompatible tree helpers and four mutations.', '18 new, 17 rechecked, 31578 bytes in all.', '     Running tests/map_removal.rs (offline)', '', 'running 2 tests', 'test invalid_index - should panic ... ok', 'test recovered_pair_layouts ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.14s']

def validation_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_TXT_EXACT else 'validation.txt'


def verify(image, objects):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    slots = imports(image)
    code = bytearray()
    rows = {}
    for start, (root, _, _) in ROOTS.items():
        tree = trace(image, objects, slots, start, root)
        print(f"{start:#x} {root}: {len(tree)} functions, {sum(r['end']-r['start'] for r in tree.values())} bytes")
        for addr, row in tree.items():
            require(addr not in rows, "duplicate FDE")
            rows[addr] = row
            row.update(layout=root, source_offset=len(code))
            code.extend(objects[row["symbol"]][0].functions[row["symbol"]][0])

    start = 0x4da86a0
    alternative = trace(image, objects, slots, start, "K4A_V8B")
    for addr, other in alternative.items():
        row = rows[addr]
        for field in ("source_body_sha256", "relocations", "bindings"):
            require(row[field] == other[field], "different alternative")
        row["alternative_symbol"] = other["symbol"]
    print("Both four-byte array keys reproduce the same seven bodies.")

    # All three wrong roots still pass the parent comparison.
    for addr, wrong in [(start, "K4_V8B"), (0x4da8860, "K8_V84"), (0x4da8a00, "K21_V8")]:
        name = root_symbol(objects, wrong)
        s, fields = objects[name][0].functions[name]
        require(len(s) == rows[addr]["end"] - addr and
                compare(s, read_at(image, addr, len(s)), fields)["relocation_qualified"], "control parent")
        try:
            trace(image, objects, slots, addr, wrong)
        except ValueError as e:
            require(str(e) == "body mismatch", "control tree")
        else:
            raise ValueError("accepted wrong layout")
    for pos, error in [(0, "body mismatch"), (42, "removal destination"), (421, "changed literal"),
                       (439, "GOT binding")]:
        try:
            trace(image, objects, slots, start, ROOTS[start][0], (start, pos))
        except ValueError as e:
            require(str(e) == error, f"control {pos}: {e}")
        else:
            raise ValueError("accepted mutation")
    print("Rejected three incompatible tree helpers and four mutations.")

    previous = json.loads((HERE.parents[1] / "byte-windows.json").read_bytes())
    old = {w["start"]: w for w in previous["windows"] if w["target"] == "node115"
           and w["evidence"] != str((HERE / "records.json").relative_to(HERE.parents[2]))}
    records, rechecked = [], []
    for addr, row in sorted(rows.items()):
        if addr in old:
            require(old[addr]["end"] == row["end"] and old[addr]["target_body_sha256"]
                    == row["target_body_sha256"], "existing interval")
            rechecked.append(dict(row, prior_id=old[addr]["id"]))
        else:
            records.append(row)
    print(f"{len(records)} new, {len(rechecked)} rechecked, {len(code)} bytes in all.")
    return dict(target_sha256=SHA256, records=records, rechecked=rechecked), code


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    doc, code = verify(load_image(), inputs(args.directory))
    for filename, content in [("records.json", json.dumps(doc, indent=2) + "\n"),
                              ("rebuilt.hex", code.hex() + "\n")]:
        path = HERE / filename
        if args.save:
            path.write_text(content)
        else:
            require(path.read_text() == content, f"changed {filename}")
