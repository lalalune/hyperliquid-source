#!/usr/bin/env python3
"""RE-010. Trailing-stop order through the two exchange calls."""
import argparse
import csv
import importlib.util
import json
import os
import struct
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SWITCH = HERE.parent / "RE-010-node115-dispatch-switches"
SPEC = importlib.util.spec_from_file_location("dispatch_switches_115", SWITCH / "verify.py")
d = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(d)
require = d.require

ARMS = (89,)
ORACLE = importlib.util.spec_from_file_location("trailing_stop_115", HERE / "oracle.py")
oracle = importlib.util.module_from_spec(ORACLE)
ORACLE.loader.exec_module(oracle)


def operands(code, base):
    fields = {}
    for ins in d.decode(code, base).values():
        if ins.bytes.startswith(b"\xff\x25"):
            require(ins.mnemonic == "jmp" and ins.size == 6, "tail jump")
            fields[ins.address + 2 - base] = (9, ins.address + 6 + struct.unpack_from("<i", ins.bytes, 2)[0])
        if ins.bytes.startswith((b"\xe8", b"\xff\x15")) or (ins.mnemonic == "lea" and "rip" in ins.op_str):
            kind = 2 if ins.mnemonic == "lea" else 9 if ins.bytes[:2] == b"\xff\x15" else 4
            fields[ins.address + ins.size - 4 - base] = (kind, d.dest(ins))
    return fields


def function(image, start):
    _, end = image.exact_fde(start)
    return image.blob[image.offset(start):image.offset(start)+end-start]


def paired(image, start, timed, changes, ranges=None):
    # Compare two native bodies, including unchanged import and data destinations.
    a, b = function(image, start), function(image, timed)
    if ranges is None:
        ranges = [(start, start+len(a))]
    def spans(body, va):
        fields = {}
        for begin, end in ranges:
            require(start <= begin < end <= start + len(body), "range")
            i, j = begin-start, end-start
            for off, value in operands(body[i:j], va+i).items():
                fields[i+off] = value
        return fields
    left, right = spans(a, start), spans(b, timed)
    require(len(a) == len(b) and left.keys() == right.keys(), "paired extents")
    require(set(changes) <= {dst for _, dst in left.values()}, "unused binding")
    mask = set()
    for at, (kind, dst) in left.items():
        require(right[at] == (kind, changes.get(dst, dst)), "timed destination")
        mask.update(range(at, at+4))
    for begin, end in ranges:
        require(all(a[i] == b[i] or i in mask for i in range(begin-start, end-start)),
                "paired instructions")
    return dict(start=start, timed=timed, ranges=ranges, direct_operands=left, timed_operands=right)


def check_sites(image, entry):
    tables, wanted = {}, {}
    with (HERE / "sites.tsv").open() as handle:
        for row in csv.DictReader(handle, delimiter="\t"):
            start, at = int(row["fde"], 0), int(row["address"], 0)
            sites = wanted.setdefault(start, {})
            require(at not in sites, "duplicate site")
            sites[at] = row["instruction"]
    starts = {va for va, _, _ in entry.values()}
    for start in sorted(starts | wanted.keys()):
        body = function(image, start)
        ops = d.decode(body, start)
        sites = wanted.get(start, {})
        for at, text in sites.items():
            ins = ops[at]
            require(f"{ins.mnemonic} {ins.op_str}".strip() == text, f"site {at:#x}")
        tables[hex(start)] = dict(end=start+len(body), sha256=d.digest(body), site_count=len(sites))
    return tables


def entries(image):
    arms = (SWITCH / "arms.tsv").read_text().splitlines()
    rows = {}
    for row in csv.DictReader(arms, delimiter="\t"):
        kind, index = row["switch"], int(row["index"])
        if index not in ARMS:
            continue
        call, va = int(row["call_va"], 0), int(row["callee_va"], 0)
        off = image.offset(call)
        ins = d.decode(image.blob[off:off+5], call)[call]
        require(ins.mnemonic == "call" and d.dest(ins) == va, "switch handler")
        rows[kind, index] = va, call, row["variant"]
    return rows



BASE = HERE.parent / "RE-010-node115-action-dispatch-logic-byte-matches/harness"
SRC = ROOT / "src/action-dispatch/src/trailing_stop.rs"
PARSER = HERE.parent / "RE-002-node115-rust-decimal-parse-bindings/roots.tsv"
FMT = 0x1506710
ARGS = ["rustc", "+1.95.0", "--crate-type", "bin", "--crate-name", "amounts",
        "--edition", "2021", "--emit=obj", "-Copt-level=3", "-Coverflow-checks=yes",
        "-Ccodegen-units=16", "-Clto=thin"]
CARGO = ["cargo", "+1.95.0", "build", "--locked", "--release", "--offline", "-p", "ad_val_ref"]
SLOTS = {
    0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df4a0: 0x635de30,
    0x64e5b38: 0x46aac00, 0x64e6a60: 0x3d19800, 0x64e50c8: 0x421e240,
    0x64e4d00: 0x3be4ba0, 0x64e4e60: 0x43099f0, 0x64e6468: 0x421e9d0,
    0x64e95c0: 0x5c44210, 0x64e0048: 0x16876b0, 0x64e0a70: FMT,
    0x64e95c8: 0x5c449c0, 0x64e0a78: 0x1688740, 0x64df6e8: 0x141e3a0,
}
IMPORTS = {0x64df508: b"memcpy", 0x64df9f8: b"bcmp"}


def links(image):
    relative = image.relative()
    require(all(relative.get(at) == dst for at, dst in SLOTS.items()), "relative slot")
    seen = set()
    for at, kind, ad, idx in image.relocations():
        if at not in IMPORTS:
            continue
        pos = image.named[".dynsym"]["offset"] + 24*idx
        name = image.named[".dynstr"]["offset"] + struct.unpack_from("<I", image.blob, pos)[0]
        symbol = IMPORTS[at] + b"\0"
        require((kind, ad) == (6, 0) and image.blob[name:name+len(symbol)] == symbol, "import")
        seen.add(at)
    require(seen == IMPORTS.keys(), "missing import")
    with PARSER.open() as data:
        row, = [r for r in csv.DictReader(data, delimiter="\t") if r["start"] == "0x5c44210"]
        require("14from_str_exact" in row["reference_attribution"] and
                row["target_sha256"] == d.digest(function(image, 0x5c44210)), "exact parser")
    return {hex(k): hex(v) for k, v in SLOTS.items()} | {hex(k): v.decode() for k, v in IMPORTS.items()}


def sources():
    text = SRC.read_text()
    start = text.index("#[inline(never)]\nfn wire_size")
    end = text.index("\n}", start)+2
    code = text[start:end].replace("fn wire_size", "pub fn wire_size", 1)
    return {"amount.rs": (code + "\n").encode(), "main.rs": (HERE / "main.rs").read_bytes()}


def build(deps):
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    if deps is None:
        folder = work / HERE.name / "target"
        env = dict(os.environ, CARGO_TARGET_DIR=str(folder))
        env.setdefault("CARGO_BUILD_JOBS", "2")
        subprocess.run(CARGO, env=env, cwd=BASE, check=True)
        deps = folder / "release/deps"
    deps = deps.resolve()
    lib, = deps.glob("libtikv_jemallocator-*.rlib")
    with tempfile.TemporaryDirectory(dir=work) as folder:
        out = Path(folder)
        for filename, text in sources().items():
            (out / filename).write_bytes(text)
        subprocess.run([*ARGS, "-L", f"dependency={deps}", "--extern", f"tikv_jemallocator={lib}",
                        "main.rs"], check=True, cwd=out)
        funcs = []
        for path in out.glob("amounts.amounts.*rcgu.o"):
            obj = d.Object(path.read_bytes())
            for name, idx, value, size in obj.functions:
                if not name.startswith("_ZN7amounts6amount9wire_size17h"):
                    continue
                section = ".text." + name
                body = obj.data[section]
                require(value == 0 and size == len(body) and obj.sections[idx]["name"] == section,
                        "source function extent")
                fields = []
                for off, info, ad in struct.iter_unpack("<QQq", obj.data[".rela" + section]):
                    symbol, sec, pos, length = obj.symbols[info >> 32]
                    item = dict(offset=off, width=4, kind=info & 0xffffffff, symbol=symbol, addend=ad)
                    if item["kind"] == 2:
                        raw = obj.data[obj.sections[sec]["name"]]
                        item["format_bytes"] = raw[pos:pos+length].hex()
                    else:
                        require(not pos, "unexpected symbol value")
                    fields.append(item)
                funcs.append((name, body, fields))
        only, = funcs
        return only


def formatter(image, source, target, fields):
    expected = [
        (29, 9, "Display3fmt", 0x64e0a78), (57, 2, ".Lanon.", 0x458ca8),
        (73, 9, "format_inner", 0x64df6e8), (188, 9, "_rjem_malloc", 0x64df480),
        (236, 9, "_rjem_sdallocx", 0x64df4a0), (254, 9, "handle_error", 0x64df498),
        (280, 9, "_rjem_sdallocx", 0x64df4a0), (288, 4, "_Unwind_Resume", 0x63f0a50)]
    ops = [ins for ins in d.decode(target, FMT).values()
           if "rip" in ins.op_str or ins.mnemonic == "call"]
    require(len(ops) == len(fields) == len(expected), "formatter field count")
    for ins, item, (off, kind, label, va) in zip(ops, fields, expected, strict=True):
        require((item["offset"], item["kind"], item["width"], item["addend"]) == (off, kind, 4, -4)
                and source[off:off+4] == bytes(4) and label in item["symbol"], "formatter symbol")
        require(ins.address + ins.size == FMT + off + 4 and
                FMT + off + 4 + struct.unpack_from("<i", target, off)[0] == va, "formatter operand")
        if kind == 2:
            pos = image.offset(va)
            require(item["format_bytes"] == image.blob[pos:pos+8].hex(), "format data")
    result = d.compare(source, target, fields)
    require(result["relocation_qualified"], "formatter instructions")
    return result


def verify(write=False, rebuild=False, deps=None):
    image = d.read_target(d.NODE.read_bytes())
    entries115 = entries(image)
    require(entries115 == {
        ("central", 89): (0x2c0bfa0, 0x2bdb162, "trailing_stop_order"),
        ("direct", 89): (oracle.DIRECT, 0x2bdcade, "trailing_stop_order"),
        ("timed", 89): (oracle.TIMED, 0x55fa9f2, "trailing_stop_order")}, "arm call")
    sites = check_sites(image, entries115)
    dynamic = links(image)
    pairs = [paired(image, a, b, {0x277e390: 0x57e1600})
             for a, b in [(0x28b5a70, 0x518e370), (0x274b760, 0x57c70c0)]]
    cases, events, coverage = oracle.compare(image.blob)
    for start, covered in coverage.items():
        code = d.decode(function(image, start), start)
        require(covered <= code.keys(), "instruction boundary")
        print(hex(start), len(covered), "of", len(code), "instructions reached")
        sites[hex(start)]["unreached"] = sorted(code.keys() - covered)
    forwarded = sum(bool(e["request"]) for e in events[:-2])
    require((len(events), forwarded) == (88, 40), "case totals")
    print(len(events), "paired probes,", forwarded, "of 86 public cases forwarded")
    record_path, raw_path = HERE / "records.json", HERE / "rebuilt.hex"
    if write or rebuild or deps is not None:
        symbol, raw, fields = build(deps)
    else:
        row, = json.loads(record_path.read_text())["records"]
        symbol, fields = row["source_symbol"], row["relocations"]
        raw = bytes.fromhex(raw_path.read_text())
    target = function(image, FMT)
    result = formatter(image, raw, target, fields)
    print(hex(FMT), "raw", result["raw_equal_bytes"], "/", len(raw),
          "non-relocation", result["equal_non_relocation_bytes"], "/", result["non_relocation_bytes"])
    record = dict(name="trailing_size_formatter", start=FMT, end=FMT+len(target),
                  file_offset=image.offset(FMT), source_symbol=symbol, source_offset=0,
                  source_bytes=len(raw), target_body_sha256=d.digest(target), source_body_sha256=d.digest(raw),
                  relocations=fields, comparison=result)
    packet = dict(target_sha256=d.SHA, capstone=d.capstone.__version__,
                  args=ARGS, cargo=CARGO, lock_sha256=d.digest((BASE / "Cargo.lock").read_bytes()),
                  source_sha256={k: d.digest(v) for k, v in sources().items()},
                  handler_sha256=d.digest(SRC.read_bytes()), sites_sha256=d.digest((HERE / "sites.tsv").read_bytes()),
                  anchors=sites, slots=dynamic, pairs=pairs, results=events, records=[record])
    for path, text in [(record_path, json.dumps(packet, indent=2)+"\n"),
                       (HERE / "vectors.tsv", cases.replace(" ", "\t")),
                       (raw_path, "\n".join(raw[i:i+64].hex() for i in range(0, len(raw), 64))+"\n")]:
        if write:
            path.write_text(text)
        else:
            require(path.read_text() == text, f"{path.name} differs")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--deps", type=Path, help="reuse a locked release/deps build")
    args = parser.parse_args()
    verify(args.write, args.rebuild, args.deps)
