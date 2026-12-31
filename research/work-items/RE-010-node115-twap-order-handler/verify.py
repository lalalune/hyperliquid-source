#!/usr/bin/env python3
"""RE-010. TWAP order creation through the first market guards."""
import argparse
import csv
import importlib.util
import json
import os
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

ARMS = (36,)
ORACLE = importlib.util.spec_from_file_location("twap_prefix", HERE / "oracle.py")
oracle = importlib.util.module_from_spec(ORACLE)
ORACLE.loader.exec_module(oracle)


def operands(code, base):
    fields = {}
    for ins in d.decode(code, base).values():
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


def compare_rust(rows):
    """Compile the public crate and run the synthetic vectors against it."""
    manifest = ROOT / "src/action-dispatch/Cargo.toml"
    work = ROOT / "work" / HERE.name
    work.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env.setdefault("CARGO_TARGET_DIR", str(work / "target"))
    args = ["cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
            "--manifest-path", str(manifest), "--message-format=json-render-diagnostics"]
    build = subprocess.run(args, env=env, text=True, stdout=subprocess.PIPE, check=True)
    compiled = [json.loads(line) for line in build.stdout.splitlines()]
    lib, = (Path(name) for obj in compiled if obj["reason"] == "compiler-artifact"
            and obj["target"]["name"] == "action_dispatch"
            for name in obj["filenames"] if name.endswith(".rlib"))
    with tempfile.TemporaryDirectory(dir=work) as temp:
        binary = Path(temp) / "compare"
        deps = lib.parent if lib.parent.name == "deps" else lib.parent / "deps"
        subprocess.run(["rustc", "+1.95.0", "--edition", "2021", "-O",
                        "-L", f"dependency={deps}", "--extern", f"action_dispatch={lib}",
                        str(HERE / "compare.rs"), "-o", str(binary)], check=True)
        subprocess.run([str(binary)], input=rows, text=True, check=True)


def verify(write=False, compare=False):
    data = d.NODE.read_bytes()
    image = d.read_target(data)
    entry = entries(image)
    require(entry == {
        ("central", 36): (0x2c1f370, 0x2bdaa44, "twap_order"),
        ("direct", 36): (0x29414e0, 0x2bdbe2e, "twap_order"),
        ("timed", 36): (0x54363a0, 0x55f9d2a, "twap_order")}, "wrong arm")
    sites = check_sites(image, entry)
    relative = image.relative()
    slots = {0x64e5b38: 0x46aac00, 0x64e4ec0: 0x3c11a70, 0x64df480: 0x6355830,
             0x64df498: 0x141e264, 0x64df4a0: 0x635de30}
    require(all(relative.get(k) == v for k, v in slots.items()), "helper address")
    pairs = [
        paired(image, 0x29414e0, 0x54363a0, {0x2c2e230: 0x556caa0}),
        paired(image, 0x22e56a0, 0x57c9f60, {0x2753840: 0x5aed270},
               [(0x22e56a0, 0x22e5866), (0x22e5941, 0x22e5960)]),
        paired(image, 0x22e5c90, 0x57ca550, {0x29aea00: 0x593da30, 0x22e7f80: 0x5af1960},
               [(0x22e5c90, 0x22e5d62)]),
        paired(image, 0x2753840, 0x5aed270, {}, [(0x2753840, 0x27538e4)]),
        paired(image, 0x22e7f80, 0x5af1960, {0x24cd450: 0x57f8ff0},
               [(0x22e7f80, 0x22e80ce), (0x22e8112, 0x22e8119)]),
        paired(image, 0x29aea00, 0x593da30, {}),
    ]
    for pair in pairs:
        for start in (pair["start"], pair["timed"]):
            if hex(start) not in sites:
                body = function(image, start)
                sites[hex(start)] = dict(end=start+len(body), sha256=d.digest(body), site_count=0)
    vectors = oracle.vectors(data)
    records = dict(target_sha256=d.SHA, capstone=d.capstone.__version__,
                   helpers={hex(k): hex(v) for k, v in slots.items()}, checked_functions=sites,
                   pairs=pairs, cases=len(vectors.splitlines()) - 1,
                   vectors_sha256=d.digest(vectors.encode()),
                   inputs={name: d.digest((ROOT / name).read_bytes()) for name in [
                       "tools/order_gate_checks_115.py", "tools/decimal_scaled_u64.py",
                       "src/action-dispatch/src/twap_order.rs", "src/action-dispatch/tests/twap_order.rs"]})
    print(sum(f["site_count"] for f in sites.values()), "instruction sites,",
          len(pairs), "native pairs including selected ranges,",
          records["cases"], "prefix traces")
    for path, text in [(HERE / "records.json", json.dumps(records, indent=2, sort_keys=True) + "\n"),
                       (HERE / "vectors.tsv", vectors)]:
        if write:
            path.write_text(text)
        else:
            require(path.read_text() == text, f"{path.name} differs")
    if compare:
        compare_rust(vectors)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--compare", action="store_true")
    args = parser.parse_args()
    verify(args.write, args.compare)
