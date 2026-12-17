"""Compare unlinked Serde sequence and visitor sections in two codegen layouts."""
import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, require

SOURCE = HERE.parent / "RE-002-node115-deps-wave-content"
PARSER = HERE.parent / "RE-001-node115-alt-l1map-insert" / "rebuild.py"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Index in the original unchanged census and expected start, including two controls.
PRIOR = {
    "census": {915: 0x1FE9C20, 916: 0x1FEC460, 1071: 0x2844A40, 1072: 0x2845760,
               1478: 0x39686F0, 1479: 0x396D650},
    "wave2": {178: 0x1FB1C20, 615: 0x39534E0},
    "wave3": {65: 0x21D08F0, 223: 0x3B2A920},
}
METHOD = {247: "TaggedContentVisitor", 387: "ContentDeserializer",
          224: "10visit_char", 165: "14visit_byte_buf"}
LAYOUTS = ("u2", "u16")


def digest(data):
    return sha256(data).hexdigest()


def earlier(target):
    for wave, indices in PRIOR.items():
        folder = HERE.parent / ("RE-002-i3929-harness-same-extent-" + wave)
        rows = json.loads((folder / "census.json").read_bytes())["records"]
        blob = (folder / "bodies.bin").read_bytes()
        for index, start in indices.items():
            row = rows[index]
            body = target.body(start)
            off = row["source_offset"]
            old = blob[off:off + len(body)]
            require(row["start"] == start and row["end"] == start + len(body)
                    and row["target_body_sha256"] == digest(body)
                    and row["source_body_sha256"] == digest(old)
                    and METHOD[len(body)] in row["source_symbol"], row["id"])
            result = compare(old, body, row["relocations"])
            require(not result["relocation_qualified"]
                    and result["raw_equal_bytes"] == row["raw_equal_bytes"], "original control")
            yield start, dict(id=row["id"], index=index, wave=wave,
                              source_sha256=digest(old), comparison=result)


def symbols(objects, parser):
    # Use ELF symbol size and value. A ThinLTO section may be named after an alias.
    symbols = {}
    mains = defaultdict(list)
    for file in sorted(objects.glob("content-*.rcgu.o")):
        with file.open("rb") as stream:
            if stream.read(4) != b"\x7fELF":
                continue
        obj = parser["Object"](file)
        for name, kind, section, value, size in obj.symbols:
            if not 0 < section < len(obj.heads):
                continue
            if kind != 2 and not name.startswith((".data.rel.ro", "anon.")):
                continue
            contents = obj.content(section)
            if kind == 2 and (value or size != len(contents)):
                continue
            data = contents[value:value + size or None]
            rows = [(o - value, k, a, ref) for o, k, a, ref in obj.relocations(section)
                    if value <= o < value + len(data)]
            symbols[name] = (data, rows)
            if (kind == 2 and size in METHOD and METHOD[size] in name
                    and "serde" in name and "deps_content" not in name):
                mains[size].append((name, data, rows))
    return symbols, mains


def fields(rows):
    return [dict(offset=o, width=4, kind=k, addend=a) for o, k, a, _ in rows]


def qualified(code, body, rows):
    return (len(code) == len(body)
            and all(k in (2, 4, 9) and a == -4 and code[o:o + 4] == bytes(4)
                    for o, k, a, _ in rows)
            and compare(code, body, fields(rows))["relocation_qualified"])


def resolve(target, start, row):
    o, k, a, _ = row
    at = start + o + struct.unpack_from("<i", target.body(start), o)[0] - a
    return target.relative[at] if k == 9 else at


def inspect_edge(target, start, symbols, row, layout):
    offset, _, _, name = row
    address = resolve(target, start, row)
    edge = dict(offset=offset, destination=address)
    if name == "_Unwind_Resume":
        require(target.plt_import(address) == name, "unwind stub")
        return dict(edge, role=name)
    code, rows = symbols[name]
    edge.update(source_bytes=len(code), source_sha256=digest(code))
    if address in target.fdes:
        child = target.body(address)
        hit = qualified(code, child, rows)
        edge.update(target_bytes=len(child), target_sha256=digest(child), qualified=hit)
        if name == "_rjem_je_sdallocx":
            require(address == 0x635DE30 and (len(code), len(child)) == (6, 165), "allocator control")
        elif offset == 70:
            require("PhantomData" in name and (len(code), len(child)) == (292, 299), "tag control")
        elif offset == 83 and layout == "u2":
            require("Visitor" in name and (len(code), len(child)) == (421, 400), "Vec control")
        else:
            require(hit, f"child {start:#x}+{offset} {name} {len(code)}/{len(child)}")
        return edge
    data = target.read(address, len(code))
    if offset == 228:
        require(not rows and data == code == b"\x0fmissing field `\xc0\x01`\0", "error format")
        return dict(edge, role="missing field")
    if offset == 310:
        path, length, line, column = struct.unpack("<QQII", data)
        filename = target.read(target.relative[address], length)
        require(path == 0 and filename.endswith(b"/serde/src/private/de.rs")
                and (line, column) == (1532, 21)
                and struct.unpack_from("<II", code, 16) == (line, column)
                and len(rows) == 1 and rows[0][:3] == (0, 1, 0), "location")
        return dict(edge, role="location", filename=filename.decode(), line=line, column=column)
    require(offset in (185, 191, 241) and len(code) == 32 and data == code
            and len(rows) == 1 and rows[0][:3] == (24, 1, 0), "expected descriptor")
    method = target.relative[address + 24]
    require(method in target.fdes, "descriptor method")
    return dict(edge, role="descriptor", method=method, method_bytes=len(target.body(method)))


def collect(build):
    parser = runpy.run_path(str(PARSER))
    target = parser["Target"]()
    require(digest(target.data) == TARGET, "node #115")
    old = dict(earlier(target))
    same_length = defaultdict(list)
    for address, frame in target.fdes.items():
        length = frame["end"] - address
        if frame["section"] == ".text" and length in METHOD:
            same_length[length].append(address)
    rows = {}
    for layout in LAYOUTS:
        table, mains = symbols(build / layout / "cgu1/release/deps", parser)
        for start in sorted(old):
            body = target.body(start)
            matches = [(name, code, fields_) for name, code, fields_ in mains[len(body)]
                       if qualified(code, body, fields_)]
            require(len(matches) == 1, f"{layout} {start:#x} {len(matches)} candidates")
            name, code, rels = matches[0]
            if start not in rows:
                rows[start] = (code, rels, {})
            first, original, evidence = rows[start]
            require(first == code and fields(rels) == fields(original), "outer compiler disagreement")
            evidence[layout] = dict(symbol=name, edges=[
                inspect_edge(target, start, table, r, layout) for r in rels
            ])
    blob = bytearray()
    output, controls = [], []
    for start, (code, rels, evidence) in rows.items():
        body = target.body(start)
        length = len(code)
        peers = sorted(a for a in same_length[length] if qualified(code, target.body(a), rels))
        result = compare(code, body, fields(rels))
        record = dict(start=start, end=start + length, target_body_sha256=digest(body),
                      source_body_sha256=digest(code), previous=old[start],
                      comparison=result, relocations=fields(rels), probes=evidence,
                      equal_extents=len(same_length[length]), compatible=peers)
        require(not result["raw_equal"] and result["raw_equal_bytes"]
                > old[start]["comparison"]["raw_equal_bytes"], "no raw improvement")
        if length == 165:
            require(len(peers) in (2, 3), "weak byte buffer control")
            controls.append(record)
            continue
        require(peers == sorted(a for a in old if len(target.body(a)) == length), "unexpected peers")
        occupied = set()
        for i, row in enumerate(rels):
            o = row[0]
            require(not qualified(code, body, rels[:i] + rels[i + 1:]), "missing relocation")
            occupied.update(range(o, o + 4))
        for i in range(length):
            if i not in occupied:
                bad = bytearray(code)
                bad[i] ^= 1
                require(not qualified(bad, body, rels), "literal mutation")
        require(not qualified(code[:-1], body, rels), "extent mutation")
        output.append(dict(record, source_offset=len(blob), source_body_len=length))
        blob.extend(code)
    require((len(output), len(controls), len(blob)) == (8, 2, 2490), "coverage")
    return dict(target_sha256=TARGET, source_sha256=digest(blob),
                records=output, withheld=controls), blob


def verify_report(archived, replay):
    """Compare all fields, allowing only a bijection of Rust legacy symbol hashes."""
    if archived == replay:
        return
    reference = json.loads(archived)
    fresh = json.loads(replay)
    require((json.dumps(fresh, indent=2) + "\n").encode() == replay, "report encoding")
    forward, reverse = {}, {}
    for group in ("records", "withheld"):
        for old, new in zip(reference[group], fresh[group], strict=True):
            for layout in LAYOUTS:
                before = old["probes"][layout]["symbol"]
                after = new["probes"][layout]["symbol"]
                a = re.fullmatch(r"(_ZN.+17h)([0-9a-f]{16})E", before)
                b = re.fullmatch(r"(_ZN.+17h)([0-9a-f]{16})E", after)
                require(a and b and a[1] == b[1], "legacy symbol stem")
                require(forward.setdefault(a[2], b[2]) == b[2] and
                        reverse.setdefault(b[2], a[2]) == a[2], "legacy symbol collision")
                new["probes"][layout]["symbol"] = before
    require((json.dumps(fresh, indent=2) + "\n").encode() == archived, "comparison.json")
    print("Verified Rust legacy symbol hash pairs", len(forward))


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("build", type=Path)
    args.add_argument("--emit", action="store_true")
    options = args.parse_args()
    report, binary = collect(options.build)
    for name, data in (("bodies.bin", binary),
                       ("comparison.json", (json.dumps(report, indent=2) + "\n").encode())):
        path = HERE / name
        if options.emit:
            path.write_bytes(data)
        if name == "comparison.json":
            verify_report(path.read_bytes(), data)
        else:
            require(path.read_bytes() == data, name)
        print(digest(data), name)
    rows = report["records"]
    previous = sum(r["previous"]["comparison"]["raw_equal_bytes"] for r in rows)
    equal = sum(r["comparison"]["raw_equal_bytes"] for r in rows)
    count = sum(len(r["relocations"]) for r in rows)
    print(TARGET, "8 partial functions, 2 withheld")
    print(previous, "->", equal, "of", len(binary), "raw bytes,",
          len(binary) - 4 * count, "literal controls,", count, "unplaced fields")


if __name__ == "__main__":
    main()
