#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Verify the saved #115 comparison and optionally follow a fresh build."""

import argparse
from collections import Counter
import json
from pathlib import Path

from layout_backend import require
from layout_build import HERE, digest, function, unwind
from layout_schedule import STEPS
from layout_refs import Graph, elf, follow, paths
from layout_owners import owners

START, END = paths.VA, paths.END
SIZE = END - START


def frame_record(frame):
    fields = ("range", "cfa", "cie", "personality", "lsda", "types", "sites", "filters")
    return {k: frame[k].hex() if isinstance(frame[k], bytes) else frame[k] for k in fields}


def record(path):
    (body, refs), frame = function(path)
    return {"body": body.hex(), "fields": refs, "unwind": frame_record(frame)}


def operand_check(refs, decoded):
    require(len(refs) == 199 and list(decoded) == [x[0] for x in refs], "operand set")
    targets = {}
    for pos, kind, add, sym in refs:
        ins, dest = decoded[pos]
        expected = 4 if ins.mnemonic == "call" and ins.size == 5 else (
            9 if ins.mnemonic == "call" or dest in (0x64E0918, 0x64E0B68) else 2)
        require(kind == expected and add == -4, "relocation kind or addend")
        require(targets.setdefault(sym, dest) == dest, "inconsistent symbol")
    require(len(targets) == 69, "unique references")


def fixed_ranges(fields):
    intervals, begin = [], 0
    for pos, *_ in fields:
        require(begin <= pos <= SIZE - 4, "overlapping fields")
        intervals.append((begin, pos))
        begin = pos + 4
    intervals.append((begin, SIZE))
    require(sum(end - start for start, end in intervals) == 7303, "fixed count")
    return intervals


def same(code, raw, intervals):
    return len(code) == len(raw) == SIZE and all(code[i:j] == raw[i:j] for i, j in intervals)


def rejected(callback, why):
    try:
        callback()
    except ValueError as exc:
        require(why in str(exc), f"{why} failed for an unexpected reason: {exc}")
    else:
        raise ValueError("accepted mutation " + why)


def controls(code, raw, fields, decoded):
    spans = fixed_ranges(fields)
    require(same(code, raw, spans), "positive control")
    scratch = bytearray(code)
    for begin, end in spans:
        for i in range(begin, end):
            scratch[i] ^= 1
            require(not same(scratch, raw, spans), "accepted fixed-byte change")
            scratch[i] ^= 1
    for i, (pos, kind, add, name) in enumerate(fields):
        rejected(lambda: operand_check(fields[:i] + fields[i + 1:], decoded), "operand set")
        changed = fields.copy()
        changed[i] = [pos, kind, add + 1, name]
        rejected(lambda: operand_check(changed, decoded), "relocation kind or addend")
    # Cross one step from each history, keeping their total counts.
    changed = [r.copy() for r in fields]
    steps = [r for r in changed if "6l1iter" in r[3]]
    steps[0][3], steps[-1][3] = steps[-1][3], steps[0][3]
    rejected(lambda: operand_check(changed, decoded), "inconsistent symbol")
    print("rejected 7303 byte flips, 199 missing operands, 199 addend errors and crossed step symbols")


def replay(target, native, data):
    reference = native.frame(START)
    raw = native.body(START, SIZE)
    require(native.fdes[START]["fde"] == 0x119BD3C and target.body(START) == raw, "selector FDE")
    caller = native.body(paths.v.CALLER, 5)
    require(caller[0] == 0xE8 and paths.v.CALLER + 5 + int.from_bytes(caller[1:], "little", signed=True)
            == START, "catch-up caller")
    actual, original = data["scheduled"], data["ordinary"]
    code = bytes.fromhex(actual["body"])
    base = bytes.fromhex(original["body"])
    fields = actual["fields"]
    require(len(base) == 8051 and digest(base) == "7e6ad062410cb0215740f73cc05b73a2123f216e9690151163f9f870ecf5a806",
            "Rust compiler digest")
    require(sum(x == y for x, y in zip(base, raw)) == 1909, "Rust control")
    require(Counter(tuple(r[1:]) for r in fields) == Counter(tuple(r[1:]) for r in original["fields"]),
            "reference multiset")
    require(elf.qualifies(code, raw, fields), "selector code")
    require(digest(code) == "6aab0b7de5101dd1dfd19cc9834aee4e11168571f28a3ea07d30d698b4878a52",
            "unplaced output")
    require(sum(x == y for x, y in zip(raw, code, strict=True)) == 7328, "raw comparison")
    require(all(code[off:off + 4] == bytes(4) for off, *_ in fields), "nonempty relocation")
    require(paths.encode(actual["unwind"]) == paths.encode(frame_record(reference)), "unwind bytes")
    insns = target.disassemble(START, raw)
    decoded = elf.base.operands(insns, START, END)
    operand_check(fields, decoded)
    print("Linux x86-64 #115", digest(native.data))
    print("Rust 8051 bytes, 1909 equal in common extent")
    print("scheduled 8099 bytes, 7328 raw, 7303/7303 outside 199 fields, exact unwind comparison")

    # The old role name denotes the database Arc. Its Rust symbol changed
    # with NativeHub. The graph check also requires the use_db consumer.
    db = data["hub_release"]
    require("9drop_slow17h" in db and sum(r[3] == db for r in fields) == 2, "hub release")
    role_fields = [[pos, kind, add, "drop_slow17h5d09" if sym == db else sym]
                   for pos, kind, add, sym in fields]
    expected = paths.sites.classify(paths.v.decode(raw, START), reference["sites"])
    before_fields = [[p, k, a, "drop_slow17h5d09" if s == db else s] for p, k, a, s in original["fields"]]
    before = paths.classify(paths.v.decode(base, 0), original["unwind"]["sites"], before_fields)
    require(paths.sites.compare(expected, before)["matching"] == 170, "ordinary call classifications")
    roles = paths.classify(paths.v.decode(code, 0), actual["unwind"]["sites"], role_fields)
    require(len(expected) == 170 and list(roles.items()) == list(expected.items()), "call classifications")
    built = paths.v.decode(code, 0)
    require(len(built) == len(insns) == 1688 and all(
        (a.address, a.size, a.mnemonic) == (b.address - START, b.size, b.mnemonic)
        for a, b in zip(built, insns, strict=True)), "instruction boundary")
    model = paths.v.analyze(code, fields)
    paths.v.validate(model, False)
    require([it["near"] for it in model["iterators"]] == [45, 46], "near branches")
    originals = paths.u.proof(START, paths.u.decode(START, raw), reference)
    observed = paths.histories(0, code, actual["unwind"], roles, originals, "r12")
    require(len(observed) == 6 and sum(len(it["paths"]) for it in observed) == 15, "cleanup")
    print("170 call offsets, families and exception classifications, 6 replacements, 15 cleanup paths")
    controls(code, raw, fields, decoded)


def release(graph):
    db, = [u for name, u in graph.consumers().items() if "6use_db17h" in name]
    symbol, = [f[3] for f in db[3] if "9drop_slow" in f[3]]
    return symbol


def child(target, graph, unit, start, dest):
    ops = elf.base.operands(target.disassemble(start, target.body(start)), start, target.fdes[start]["end"])
    names = {field[3] for field in unit[3] if target.relative.get(ops[field[0]][1], ops[field[0]][1]) == dest}
    name, = names
    selected = next(field for field in unit[3] if field[3] == name)
    return graph.definition(unit, selected)


def variants(directory, target, code):
    for label, expected in (("vector", 82), ("eight", 850)):
        graph = Graph(directory / label)
        require(graph.selector[2] == code, "selector changed in ownership control")
        hub = child(target, graph, graph.selector, START, 0x457C3F0)
        require(hub[1] == release(graph), "release control")
        if label == "vector":
            unit, va = hub, 0x457C3F0
        else:
            table = child(target, graph, hub, 0x457C3F0, 0x392E540)
            unit = child(target, graph, table, 0x392E540, 0x3907B70)
            va = 0x3907B70
        native = target.body(va)
        require(len(unit[2]) == expected and not elf.qualifies(unit[2], native, unit[3]), "owner control")
        print(label, "same selector code,", hex(va), expected, "vs", len(native))


def measure(directory, target, native):
    path = directory / "hub"
    graph = Graph(path)
    prior = path / (path / "original.txt").read_text().strip()
    base, actual = record(prior), record(path / "scheduled.o")
    require(base["body"] == graph.original[2].hex() and actual["body"] == graph.selector[2].hex(),
            "ELF readers disagree")
    refs, _ = follow(target, graph)
    pairs, routes = owners(target, native, graph)
    variants(directory, target, graph.selector[2])
    omitted = {}
    for step in STEPS:
        (code, fs), _ = function(path / f"without-{step}.o")
        require(len(fs) == 199 and not elf.qualifies(code, target.body(START), fs), "schedule control " + step)
        omitted[step] = [len(code), digest(code)]
    print("all six omitted scheduling choices failed", [x[0] for x in omitted.values()])
    data = dict(ordinary=base, scheduled=actual, hub_release=release(graph),
                omitted=omitted, routes_sha256=routes)
    return {"layout.json": paths.encode(data), "operands.tsv": refs, "functions.tsv": pairs}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--objects", type=Path, help="fresh output from layout_build.py")
    args = parser.parse_args()
    paths.manifest()
    target = elf.Target()
    native = unwind.load_target()
    data = json.loads((HERE / "layout.json").read_bytes())
    replay(target, native, data)
    if args.objects:
        for name, content in measure(args.objects, target, native).items():
            require((HERE / name).read_bytes() == content, "fresh evidence " + name)
        print("fresh compiler records, operand and function tables reproduced")


if __name__ == "__main__":
    main()
