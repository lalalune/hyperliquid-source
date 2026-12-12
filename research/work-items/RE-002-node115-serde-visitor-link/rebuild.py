"""Predict serde Visitor operand placements from other methods of a common caller."""
import argparse
import bisect
from collections import Counter, defaultdict
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import runpy
import struct
import subprocess
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = HERE.parent
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare

DEFAULTS = ITEMS / "RE-002-node115-serde-core-visitor-defaults-census"
LAYOUTS = ITEMS / "RE-002-node115-serde-core-visitor-layouts-census"
WAVE3 = ITEMS / "RE-002-node115-thinlto-wave3-census"
PRIOR = runpy.run_path(str(DEFAULTS / "census.py"))
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TRIPLE = "x86_64-unknown-linux-gnu"
ORDER = ("bool bytes map str borrowed_str newtype_struct seq i8 u8 i16 i32 i64 "
         "u16 u32 u64 f32 f64 unit none").split()
TEMPLATE = b"\x0einvalid type: \xc0\x0b, expected \xc0\x00"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(blob):
    return sha256(blob).hexdigest()


def build(target_dir):
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir.resolve()), RUSTFLAGS="-C save-temps")
    env.setdefault("CARGO_BUILD_JOBS", "4")
    for package in (DEFAULTS / "harness_main", DEFAULTS / "harness_structs", LAYOUTS / "harness"):
        subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
                        "--target", TRIPLE, "--manifest-path", package / "Cargo.toml"],
                       cwd=ROOT, env=env, check=True)
    return target_dir / TRIPLE / "release/deps"


def check_roles(path, symbols):
    # The census retains the offsets and kinds. Also authenticate which source
    # symbol each relocation names, before assigning it a destination.
    dump = subprocess.check_output(["objdump", "-r", path], text=True)
    for symbol in symbols:
        marker = symbol + "]:"
        require(dump.count(marker) == 1, "unique method relocation section")
        lines = dump[dump.index(marker):].split("\n", 7)[2:7]
        vtable, unexpected, display, message, error = [line.split()[2] for line in lines]
        require("anon." in vtable and "anon." in message and vtable != message,
                "anonymous vtable and format data")
        require("serde_core..de..Unexpected" in unexpected and "Display$GT$3fmt" in unexpected,
                "unexpected value formatter")
        require("$$RF$T$u20$as$u20$core..fmt..Display$GT$3fmt" in display, "Display thunk")
        require(PRIOR["is_allowed_error_ctor_symbol"](error), "rmp-serde error call")


def load_methods(deps):
    sources, rows, constructors = {}, {}, {}
    units = defaultdict(dict)
    for packet in (DEFAULTS, LAYOUTS):
        census = json.loads((packet / "census.json").read_bytes())
        bodies = (packet / "bodies.bin").read_bytes()
        require(digest(bodies) == census["bodies"]["sha256"], "source archive changed")
        for row in census["records"]:
            start = row["start"]
            off = row["source_offset"]
            blob = bodies[off:off + row["bytes"]]
            require(start not in rows and digest(blob) == row["source_body_sha256"], "source record")
            require(PRIOR["is_allowed_visitor_default_symbol"](row["symbol"]), "visitor symbol")
            method = re.search(r"visit_(\w+)17h[0-9a-f]+E", row["symbol"]).group(1)
            fields = tuple((r["offset"], r["kind"], r["addend"]) for r in row["relocations"])
            require([f[1] for f in fields] == [2, 9, 2, 2, 4], "relocation type sequence")
            require(all(addend == -4 and blob[pos:pos+4] == bytes(4)
                        for pos, _, addend in fields), "nonempty source displacement")
            previous = units[row["cgu"]].setdefault(row["symbol"], (blob, fields))
            require(previous == (blob, fields), "inconsistent source symbol")
            sources[start] = (blob, fields)
            rows[start] = method
        for ctor in census["authenticated_callees"]:
            off = ctor["source_offset"]
            body = bodies[off:off + ctor["bytes"]]
            require(digest(body) == ctor["source_body_sha256"] and
                    PRIOR["is_allowed_error_ctor_symbol"](ctor["symbol"]), "error constructor")
            constructors[ctor["va"]] = (body, ctor["relocations"])

    if deps:
        for name, wanted in units.items():
            check_roles(deps / name, wanted)
            obj = (deps / name).read_bytes()
            for aliases, body, fields in PRIOR["object_functions_xindex"](obj):
                for symbol in aliases:
                    if symbol in wanted:
                        require(wanted.pop(symbol) == (body, tuple(fields)), "rebuilt method " + symbol)
            require(not wanted, f"{name} has {len(wanted)} missing methods")
    return sources, rows, constructors


def direct_edges(text, base, ends, methods):
    # Only prefilter possible caller FDEs here. A displacement in data is not an edge.
    starts = sorted(ends)
    candidates = defaultdict(set)
    for match in re.compile(b"[\xe8\xe9]").finditer(text, 0, len(text)-4):
        i = match.start()
        dest = base + i + 5 + struct.unpack_from("<i", text, i+1)[0]
        if dest not in methods:
            continue
        index = bisect.bisect_right(starts, base+i) - 1
        if index >= 0 and starts[index] not in methods:
            caller = starts[index]
            if base+i+5 <= ends[caller]:
                candidates[caller].add(dest)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for caller, possible in sorted(candidates.items()):
        if len(possible) < 2:
            continue
        body = text[caller-base:ends[caller]-base]
        calls = {}
        for site, size, mnemonic, _ in decoder.disasm_lite(body, caller):
            pos = site - caller
            if size == 5 and mnemonic in ("call", "jmp") and body[pos] in (0xe8, 0xe9):
                dest = site + 5 + struct.unpack_from("<i", body, pos+1)[0]
                if dest in possible:
                    calls[dest] = site
        if len(calls) >= 2:
            yield caller, calls


def plan(edges, methods):
    # Inlined deserializers may contain two distinct newtype dispatches. Make one
    # prediction per destination before consulting any visitor's linked operands.
    anchors = set()
    choices = defaultdict(list)
    for caller, calls in edges:
        groups = [[]]
        for dest in sorted(calls, key=calls.get):
            if methods[dest] == "newtype_struct" and any(
                    methods[x] == "newtype_struct" for x in groups[-1]):
                groups.append([])
            groups[-1].append(dest)
        for group in groups:
            if len({methods[x] for x in group}) < 2:
                continue
            anchor = min(group, key=lambda x: (ORDER.index(methods[x]), x))
            anchors.add(anchor)
            for dest in group:
                if methods[dest] != methods[anchor]:
                    choices[dest].append((-len(group), caller, anchor, calls[anchor], calls[dest]))
    return anchors, {dest: min(options)[1:] for dest, options in choices.items() if dest not in anchors}


def fixed_targets(data, rodata, rel_map, native):
    # The formatter for Unexpected has an independent post-ThinLTO source census.
    prior = json.loads((WAVE3 / "census.json").read_bytes())
    row, = (r for r in prior["records"] if r["start"] == 0x5c4f380)
    require("serde_core..de..Unexpected" in row["symbol"], "Unexpected formatter symbol")
    offset = row["source_offset"]
    body = (WAVE3 / "bodies.bin").read_bytes()[offset:offset + row["end"] - row["start"]]
    require(digest(body) == row["source_body_sha256"] and
            compare(body, native(row["start"]), row["relocations"])["relocation_qualified"],
            "Unexpected formatter source")
    got, = (s for s in PRIOR["sections"](data) if s["name"] == ".got")
    slot, = (a for a, value in rel_map.items() if value == row["start"]
             and got["address"] <= a < got["address"] + got["size"])
    ro = data[rodata["offset"]:rodata["offset"] + rodata["size"]]
    require(ro.count(TEMPLATE) == 1, "unique format template")
    return slot, rodata["address"] + ro.index(TEMPLATE)


def place(source, start, bindings):
    body, fields = source
    result = bytearray(body)
    for (offset, _, addend), address in zip(fields, bindings, strict=True):
        struct.pack_into("<i", result, offset, address + addend - start - offset)
    return bytes(result)


def replay(deps):
    data = (ROOT / PRIOR["TARGET"]).read_bytes()
    require(digest(data) == TARGET, "node #115 SHA-256")
    text, ro, relro, rel_map, _, ends = PRIOR["load_node115_elf"](data)
    base = text["address"]
    code = data[text["offset"]:text["offset"] + text["size"]]
    sources, methods, ctors = load_methods(deps)
    anchors, predictions = plan(direct_edges(code, base, ends, methods), methods)
    require(anchors.isdisjoint(predictions), "anchor leakage")

    def native(start):
        return code[start-base:ends[start]-base]

    got, template = fixed_targets(data, ro, rel_map, native)
    for start, (body, fields) in ctors.items():
        require(compare(body, native(start), fields)["relocation_qualified"], "rmp Error::custom")
    placements = {}
    for anchor in sorted(anchors):
        raw = native(anchor)
        body, fields = sources[anchor]
        bindings = tuple(anchor + offset - addend + struct.unpack_from("<i", raw, offset)[0]
                         for offset, _, addend in fields)
        vtable, slot, shim, message, error = bindings
        require(PRIOR["resolve_expected_vtable"](data, text, ro, relro, rel_map, ends, vtable),
                "Expected vtable and string")
        require(native(shim) == bytes.fromhex("488b07488b4f08488b49184889c7ffe1"), "Display thunk")
        require(slot == got and message == template and error in ctors, "common destinations")
        require(place((body, fields), anchor, bindings) == raw, "anchor shape")
        placements[anchor] = bindings

    archive = bytearray()
    table = ["start\tcaller\tanchor\tanchor_site\tsibling_site\toffset\tlength\tunequal_bytes"]
    stats = Counter(input_visitors=len(methods), reserved_anchors=len(anchors),
                    predictions=len(predictions), ungrouped=len(methods)-len(anchors)-len(predictions))
    for dest, (caller, anchor, anchor_site, sibling_site) in sorted(predictions.items()):
        bindings = placements[anchor]
        linked = place(sources[dest], dest, bindings)
        raw = native(dest)
        differences = sum(a != b for a, b in zip(linked, raw, strict=True))
        table.append(f"{dest:#x}\t{caller:#x}\t{anchor:#x}\t{anchor_site:#x}\t{sibling_site:#x}\t"
                     f"{len(archive)}\t{len(linked)}\t{differences}")
        archive.extend(linked)
        if differences:
            first, _, _ = sources[dest][1][0]
            require(linked[:first] == raw[:first] and linked[first+4:] == raw[first+4:],
                    "unexpected difference outside the predicted visitor vtable")
            stats.update(rejected=1, rejected_bytes=len(linked), rejected_unequal_bytes=differences)
            continue
        for field in range(5):
            wrong = list(bindings)
            wrong[field] += 8
            require(place(sources[dest], dest, wrong) != raw, "wrong binding control")
        stats.update(raw_equal=1, raw_equal_bytes=len(linked), controls=5)
    report = dict(target_sha256=TARGET, unexpected_got=hex(got), template=hex(template),
                  summary=dict(stats), archive_sha256=digest(archive))
    return {"placed.bin": bytes(archive), "predictions.tsv": ("\n".join(table)+"\n").encode(),
            "summary.json": (json.dumps(report, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", type=Path, help="rebuild all three locked harnesses offline")
    parser.add_argument("--output", type=Path, help="write outputs instead of comparing committed artifacts")
    args = parser.parse_args()
    result = replay(build(args.build_dir) if args.build_dir else None)
    if args.output:
        args.output.mkdir(parents=True, exist_ok=True)
    for name, blob in result.items():
        if args.output:
            (args.output / name).write_bytes(blob)
        else:
            require((HERE / name).read_bytes() == blob, f"{name} drift")
    print(result["summary.json"].decode(), end="")
