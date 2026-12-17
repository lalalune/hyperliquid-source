#!/usr/bin/env python3
"""Follow the MultiSig class-flag route through the #115 selector and batch predicate."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SRC = ROOT / "src/action-dispatch/src"
PRIOR = HERE.parent / "RE-010-node115-dispatch-admission/records.json"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


d = load("dispatch_switches_115", HERE.parent / "RE-010-node115-dispatch-switches/verify.py")
o = load("reduction_oracle_115", HERE / "oracle.py")
require = d.require
FLAGS = ["rustc", "+1.95.0", *d.FLAGS, "--crate-name", "red", "--crate-type", "bin",
         "--emit=obj", "-Ccodegen-units=16", "-Clto=thin"]
SYMBOL = "_ZN3red8reducing17h"
INNER = 0x2c12690


def rebuild():
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        subprocess.run([*FLAGS, HERE / "main.rs"], check=True, cwd=tmp)
        rows = []
        for path in Path(tmp).glob("red.red.*.rcgu.o"):
            obj = d.Object(path.read_bytes())
            for name, section, pos, size in obj.functions:
                if not name.startswith(SYMBOL):
                    continue
                text = ".text." + name
                body = obj.data[text]
                require(obj.sections[section]["name"] == text and pos == 0 and size == len(body),
                        "source extent")
                fields = [dict(offset=at, width=4, kind=kind, symbol=symbol, addend=addend)
                          for at, kind, symbol, addend in obj.relocations(text)]
                rows.append((name, body, fields))
        result, = rows
        return result


def body(image, start):
    a, b = image.exact_fde(start)
    off = image.offset(a)
    return image.blob[off:off+b-a]


def routing(image, ops, prior):
    nested = d.decode(body(image, INNER), INNER)
    calls = {a: d.dest(i) for a, i in nested.items() if i.mnemonic == "call"
             and i.bytes.startswith((b"\xe8", b"\xff\x15"))}
    require(calls[0x2c127af] == 0x64e7a78 and calls[0x2c12954] == 0x2bdb5b0
            and calls[0x2c12998] == 0x2c202b0 and calls[0x2c129d9] == 0x2c206b0,
            "nested admission order")
    slots = image.relative()
    require(slots[0x64e7a78] == o.CLASSIFY and slots[o.SLOT] == o.BATCH, "function slots")
    tail = ops[0x36c3144]
    require(tail.bytes[:2] == b"\xff\x25" and tail.address+6 +
            struct.unpack_from("<i", tail.bytes, 2)[0] == o.SLOT, "batch tail")
    require(d.dest(ops[0x36c3105]) == o.TABLE, "jump table reference")
    offset = image.offset(o.TABLE)
    targets = [o.TABLE+x for x in struct.unpack_from("<92i", image.blob, offset)]
    require(all(x in ops for x in targets) and [x-o.CLASSIFY for x in targets] ==
            prior["classifier_rust_offsets"], "table entries")
    return targets


def compare(target, source, fields):
    require(len(target) == len(source) == 91 and len(fields) == 1, "batch extent")
    field = fields[0]
    require((field["offset"], field["width"], field["kind"], field["addend"]) == (26, 4, 4, -4)
            and field["symbol"].startswith(".text._ZN4core3ptr31drop_in_place$LT$red..Fault$GT$17h")
            and source[25:30] == b"\xe8" + bytes(4), "drop relocation")
    require(d.dest(d.decode(target, o.BATCH)[o.BATCH+25]) == o.DROP, "drop target")
    metrics = d.compare(source, target, fields)
    require(metrics["relocation_qualified"], "non-relocation mismatch")
    return metrics


def verify(write=False, compile_again=False):
    image = d.read_target(d.NODE.read_bytes())
    prior = json.loads(PRIOR.read_text())
    require(prior["target_sha256"] == d.SHA, "previous target")
    record_path, raw_path = HERE / "records.json", HERE / "rebuilt.hex"
    if write or compile_again:
        name, source, fields = rebuild()
    else:
        row, = json.loads(record_path.read_text())["records"]
        name, source, fields = row["source_symbol"], bytes.fromhex(raw_path.read_text()), row["relocations"]
    require(name.startswith(SYMBOL), "function symbol")
    code = {a: body(image, a) for a in [o.CLASSIFY, o.BATCH, o.DROP]}
    ops = {a: d.decode(buf, a) for a, buf in code.items()}
    targets = routing(image, ops[o.CLASSIFY], prior)
    batch = code[o.BATCH]
    metrics = compare(batch, source, fields)
    seen, traces = o.run(image.blob)
    require(len(traces) == 358 and seen <= set().union(*ops.values()), "trace scope")
    coverage = {}
    for start, group in ops.items():
        visited = sorted(seen.intersection(group))
        if start != o.DROP:
            missing = set(group).difference(seen)
            require(missing == ({0x36c3116} if start == o.CLASSIFY else set())
                    and all(group[a].mnemonic == "nop" for a in missing),
                    "unvisited instruction")
        coverage[hex(start)] = dict(end=start+len(code[start]), sha256=d.digest(code[start]),
                                    instructions=len(group), visited=visited)
        print(hex(start), len(visited), "of", len(group), "instructions")
    require(len(coverage[hex(o.DROP)]["visited"]) == 15, "error disposal path")
    prior_sizes = {x["name"]: x["length"] for x in prior["builds"]
                   if x["start"] in (o.BATCH, o.CLASSIFY)}
    require(prior_sizes == {"classify": 138, "batch_reduction_flag": 61}, "previous extents")
    row = dict(name="batch_reduction_flag", start=o.BATCH, end=o.BATCH+len(batch),
               file_offset=image.offset(o.BATCH), target_body_sha256=d.digest(batch),
               source_body_sha256=d.digest(source), source_offset=0, source_bytes=len(source),
               source_symbol=name, relocations=fields, call_target=o.DROP, comparison=metrics)
    paths = [HERE / "main.rs", SRC / "dispatch.rs", SRC / "classifier.rs", PRIOR]
    packet = dict(target_sha256=d.SHA, capstone=d.capstone.__version__, flags=FLAGS,
                  inputs={str(p.relative_to(ROOT)): d.digest(p.read_bytes()) for p in paths},
                  previous_lengths=prior_sizes, table_va=o.TABLE, entries=targets, coverage=coverage,
                  records=[row], columns=["tag", "depth", "count_or_flag", "first_false", "result",
                                          "rows_read", "length_errors"], traces=traces)
    for path, content in [(record_path, json.dumps(packet, indent=2) + "\n"),
                          (raw_path, source.hex() + "\n")]:
        if write:
            path.write_text(content)
        else:
            require(path.read_text() == content, f"{path.name} differs")
    print(len(traces), "traces,", len(targets), "table entries, raw", metrics["raw_equal_bytes"],
          "/", len(batch), "unmasked", metrics["non_relocation_bytes"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    verify(args.write, args.rebuild)
