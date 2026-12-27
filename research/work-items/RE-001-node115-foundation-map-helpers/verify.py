"""Verify complete alloc functions called from the authenticated node #115 map entries."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
MAP = HERE.parent / "RE-001-node115-foundation-map-call-bindings"
LAYOUTS = HERE.parent / "RE-001-node115-foundation-map-layouts"
common = runpy.run_path(str(MAP / "verify.py"))
bucket = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-bucket-timestamp/verify.py"))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, require

sha = common["sha"]
read_at = bucket["read_at"]
METHODS = ("12insert_entry", "10insert_mut", "9remove_kv")
FIXED = {
    "_rjem_sdallocx": 0x635de30, "_rjem_malloc": 0x6355830, "18handle_alloc_error": 0x141e251,
    "9panic_fmt": 0x1680e80, "5panic": 0x1680e60, "16panic_in_cleanup": 0x1680cab,
    "13unwrap_failed": 0x1680c10,
}


def destinations(image):
    calls = defaultdict(list)
    for path in (MAP / "bindings.json", MAP / "wave20.json", LAYOUTS / "records.json"):
        doc = json.loads(path.read_bytes())
        require(doc["target_sha256"] == SHA256, "parent digest")
        for row in doc.get("windows", doc.get("records")):
            start = int(row["start"], 16) if isinstance(row["start"], str) else row["start"]
            _, end = image.exact_fde(start)
            parent = read_at(image, start, end - start)
            require(sha(parent) == row.get("target_hash", row.get("target_body_sha256")), "parent body")
            for edge in row["candidates"][0]["bindings"]:
                method = edge.get("source_helper", "").split("$")[-1]
                if method not in METHODS:
                    continue
                pos = edge["offset"]
                require(parent[pos - 1] == 0xe8, "direct parent call")
                target = start + pos + 4 + struct.unpack_from("<i", parent, pos)[0]
                require(target == int(edge["destination"], 16), "parent displacement")
                calls[target].append(dict(parent=start, offset=pos, method=method))
    return calls


def data_binding(image, dest, build, section, value):
    data = build.data[section][value:]
    if section.startswith(".rodata"):
        require(data in (b"index out of bounds", b"assertion failed: idx < CAPACITY",
                         b"assertion failed: self.height > 0"), "unknown literal")
        require(data == read_at(image, dest, len(data)), "literal mismatch")
        return dict(literal=data.decode())
    require(section.startswith(".data.rel.ro") and len(data) == 24, "Location layout")
    (offset, kind, addend, (_, path_section, begin)), = build.operands(section)
    require((offset, kind) == (value, 1), "Location path binding")
    size, line, col = struct.unpack_from("<QII", data, 8)
    begin += addend
    path = build.data[path_section][begin:begin + size]
    require(path.startswith(b"/rustc/59807616e") and b"/library/alloc/" in path, "sysroot path")
    require(data[8:] == read_at(image, dest + 8, 16), "Location coordinates")
    require(path == read_at(image, image.relative()[dest], size), "Location file")
    return dict(location=[path.decode(), line, col])


def resolve(image, objects, build, name, start, target, children):
    edges = []
    for pos, kind, addend, (label, section, value) in build.operands(".text." + name):
        require(addend == -4, "relative field addend")
        dest = start + pos + 4 + struct.unpack_from("<i", target, pos)[0]
        row = dict(offset=pos, kind=kind, destination=dest)
        if kind == 2:
            owner = build
            if not section:
                owner, section, value = objects[label]
            row.update(data_binding(image, dest, owner, section, value))
        elif kind == 4 and label == "_Unwind_Resume":
            require(bucket["plt_import"](image, dest) == label, "unwind import")
            row["import"] = label
        else:
            require(kind in (4, 9), "unexpected code relocation")
            if kind == 9:
                dest = image.relative()[dest]
                row["resolved"] = dest
            label = bucket["code_symbol"](build, label, section)
            row["symbol"] = bucket["symbol_label"](label)
            fixed = next((addr for suffix, addr in FIXED.items() if label.endswith(suffix)), None)
            if fixed is not None:
                require(kind == 9 and dest == fixed, "fixed GOT binding")
            else:
                _, end = image.exact_fde(dest)
                linked = read_at(image, dest, end - dest)
                row.update(target_size=len(linked), target_hash=sha(linked))
                owner = build if label in build.functions else objects[label][0]
                source, fields = owner.functions[label]
                row.update(source_size=len(source), source_hash=sha(source))
                if len(source) == len(linked):
                    metrics = compare(source, linked, fields)
                    row["comparison"] = metrics
                    if metrics["relocation_qualified"] and label.startswith("_ZN5alloc11collections"):
                        children[dest].append((start, pos, label, source, fields, metrics))
        edges.append(row)
    return edges


def verify(image, deps):
    calls = destinations(image)
    by_size = defaultdict(list)
    objects = {}
    for path in sorted(deps.glob("map_probe-*.foundation_map_replay-*.rcgu.o")):
        build = common["Build"](path.read_bytes())
        for name, section, value in build.symbols:
            if section and name:
                objects[name] = build, section, value
        for name, (body, _) in build.functions.items():
            if name.startswith("_ZN5alloc11collections") and any(op + "17h" in name for op in METHODS):
                by_size[len(body)].append((name, build))
    rows, source_bytes, misses = [], bytearray(), []
    children = defaultdict(list)
    for start, parents in sorted(calls.items()):
        _, end = image.exact_fde(start)
        target = read_at(image, start, end - start)
        method, = {p["method"] for p in parents}
        matches = []
        for name, build in sorted(by_size[len(target)], key=lambda item: item[0]):
            if method + "17h" not in name:
                continue
            body, masks = build.functions[name]
            metrics = compare(body, target, masks)
            if metrics["relocation_qualified"]:
                matches.append((name, build, body, masks, metrics))
        if not matches:
            misses.append(dict(start=start, end=end, parents=parents))
            continue
        name, build, body, masks, metrics = matches[0]
        bindings = resolve(image, objects, build, name, start, target, children)
        if not rows:
            controls(image, objects, build, name, start, target, body, masks, bindings)
        require(len(bindings) == len(masks), "missing binding")
        require(any("location" in edge for edge in bindings), "missing Location")
        rows.append(dict(start=start, end=end, parents=parents, symbol=name,
                         compatible_symbols=[item[0] for item in matches], bindings=bindings,
                         source_offset=len(source_bytes), source_body_sha256=sha(body),
                         target_body_sha256=sha(target), relocations=masks, comparison=metrics))
        source_bytes.extend(body)
    require(rows, "no alloc matches")
    print(f"{len(rows)}/{len(calls)} distinct insertion and removal targets, {len(source_bytes)} bytes")
    print(Counter(row["parents"][0]["method"] for row in rows))
    for start, refs in sorted(children.items()):
        _, end = image.exact_fde(start)
        target = read_at(image, start, end - start)
        _, _, name, body, masks, metrics = refs[0]
        require(all(item[3] == body and item[4] == masks for item in refs), "ambiguous child body")
        parents = [dict(parent=parent, offset=pos) for parent, pos, *_ in refs]
        rows.append(dict(start=start, end=end, parents=parents, symbol=bucket["symbol_label"](name),
                         source_offset=len(source_bytes), source_body_sha256=sha(body),
                         target_body_sha256=sha(target), relocations=masks, comparison=metrics))
        source_bytes.extend(body)
    print(f"{len(children)} additional second-level target bodies, {len(source_bytes)} bytes total")
    # Older censuses reserve every interval listed under "records". Compare
    # every function first, then report existing witnesses separately.
    registry = json.loads((HERE.parents[1] / "byte-windows.json").read_bytes())
    prior = {w["start"]: w for w in registry["windows"] if w["target"] == "node115"
             and w["evidence"] != str((HERE / "records.json").relative_to(HERE.parents[2]))}
    additions, rechecked = [], []
    for row in rows:
        old = prior.get(row["start"])
        if old is None:
            additions.append(row)
        else:
            require(old["end"] == row["end"] and old["target_body_sha256"] == row["target_body_sha256"],
                    "prior target mismatch")
            rechecked.append(dict(row, prior_id=old["id"]))
    print(f"{len(additions)} new, {len(rechecked)} checked again")
    return dict(target_sha256=SHA256, records=additions, rechecked=rechecked, unmatched=misses), source_bytes


def controls(image, objects, build, name, start, target, source, masks, bindings):
    changed = bytearray(target)
    changed[0] ^= 1
    require(not compare(source, changed, masks)["relocation_qualified"], "opcode control")
    for key, error in [("literal", "literal mismatch"), ("location", "Location coordinates")]:
        edge = next(b for b in bindings if key in b)
        changed = bytearray(target)
        changed[edge["offset"]] ^= 1
        require(compare(source, changed, masks)["relocation_qualified"], "relocation control")
        try:
            resolve(image, objects, build, name, start, changed, defaultdict(list))
        except ValueError as exc:
            require(str(exc) == error, f"unexpected {key} control failure")
        else:
            raise ValueError(f"accepted redirected {key}")
    print("Rejected mutated opcode, redirected literal and redirected Location.")


EXPECTED_VALIDATION_TXT_EXACT = ['Rejected mutated opcode, redirected literal and redirected Location.', '225/227 distinct insertion and removal targets, 71550 bytes', "Counter({'10insert_mut': 111, '12insert_entry': 111, '9remove_kv': 3})", '231 additional second-level target bodies, 391619 bytes total', '152 new, 304 checked again', '    Finished `release` profile [optimized] target(s) in 2m 03s', 'Rejected mutated opcode, redirected literal and redirected Location.', '225/227 distinct insertion and removal targets, 71550 bytes', "Counter({'10insert_mut': 111, '12insert_entry': 111, '9remove_kv': 3})", '231 additional second-level target bodies, 391619 bytes total', '152 new, 304 checked again', '    Finished `release` profile [optimized] target(s) in 2m 04s']

def validation_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_TXT_EXACT else 'validation.txt'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("deps", type=Path)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = load_image()
    doc, code = verify(image, args.deps)
    for filename, content in [("records.json", json.dumps(doc, indent=2) + "\n"),
                              ("rebuilt.hex", code.hex() + "\n")]:
        path = HERE / filename
        if args.save:
            path.write_text(content)
        else:
            require(path.read_text() == content, f"changed {filename}")


if __name__ == "__main__":
    main()
