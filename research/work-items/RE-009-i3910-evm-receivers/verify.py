#!/usr/bin/env python3
"""Replay from repository root. All target and prior packet inputs are read-only."""
import argparse
import csv
import json
from pathlib import Path

from proof import (
    ARRAY, DEC, EMPTY, ENCODE, EVEN, HERE, HEX_VEC, JOURNAL, NUM, ODD, READER, SHARED,
    STATIC, TARGET, WORK, hexes, read_binary, require, sha,
)
import consumers
import dispatch
import reader

FIELDS = ["lane", "start", "pc", "kind", "method", "cells", "targets"]


def inputs():
    rows = (HERE / "INPUTS.sha256").read_text().splitlines()
    require(len(rows) == 14, "input count")
    for line in rows:
        digest, path = line.split("  ")
        require(sha(Path(path).read_bytes()) == digest, "input hash " + path)


def summary(sites, classifier, cases, clones, tables):
    positive = cases["positive"]
    require(positive == hexes({ODD, EVEN}) and cases["zero"] == [hex(STATIC)], "success partitions")
    all_positive = hexes({ODD, EVEN, SHARED})
    bounds = [FIELDS]
    conditional = [["start", "pc", "case", "input_tables", "receiver_tables", "targets"]]
    for pc, item in sites.items():
        kind, targets = "open", []
        if pc in classifier:
            actual = cases[classifier[pc]]
            targets = hexes({int(tables[x]["drop"], 16) for x in actual})
            kind = "fixed" if len(targets) == 1 else "bounded"
        else:
            call = item["method"] == "bytes_input_clone"
            for role, inputs in (("ef01", positive), ("legacy", all_positive),
                                 ("empty_prefix", [hex(EMPTY)])):
                if call and role == "empty_prefix":
                    continue
                receivers = inputs if call else sorted({clones[t] for t in inputs})
                selected = hexes({int(tables[x]["clone" if call else "drop"], 16) for x in receivers})
                conditional.append([item["start"], pc, role,
                                    ",".join(inputs) if role != "empty_prefix" else "",
                                    ",".join(receivers), ",".join(selected)])
        bounds.append(["storage", item["start"], pc, kind, item["method"], "0", ",".join(targets)])
    require(len(bounds) == 10 and len(conditional) == 17, "site partition")
    require([(r[2], r[3], r[-1]) for r in bounds[1:] if r[3] != "open"] == [
        ("0x39165dc", "fixed", "0x161bce0"), ("0x39167d9", "bounded", "0x161c3f0,0x161c4c0"),
        ("0x391682b", "fixed", "0x161bce0")], "unconditional bounds")
    require(all(r[-1] == ("0x44e5d40" if r[2] == "empty_prefix" else "0x161bc50")
                for r in conditional[1:] if sites[r[1]]["method"] == "bytes_clone_result_drop"),
            "conditional clone-result drops")
    return bounds, conditional


def negative_controls(b, tables):
    """Mutate private decoder views for one check at a time, preserving the artifact and evidence."""
    rejected = []
    for label, a, off, position, bit, fn in (
        ("mode zero", DEC, 0x13, 1, 1, reader.transit),
        ("flipped sequence-mode test", READER, 0x4d2, 1, 1, reader.transit),
        ("numeric succeeds", NUM, 0x1e2, 3, 1, reader.numbers),
        ("map succeeds", 0x3eeabb0, 0x64, 3, 1, reader.transit),
        ("sequence counter skips", ARRAY, 0x61, 2, 1, reader.sequence),
        ("grow on inequality", ARRAY, 0x110, 1, 1, reader.sequence),
        ("hex output length register", HEX_VEC, 0x240, 2, 8, reader.hex_string),
        ("wrong sequence aggregate", READER, 0x6b1, 3, 8, reader.transit),
        ("zero path inverted", DEC, 0x74, 0, 1, consumers.decoder),
        ("Arc table offset", DEC, 0x27b, 3, 8, consumers.carried),
        ("new count three", dispatch.PROMOTE, 0x51, 4, 1, dispatch.promotion),
        ("CAS replacement", dispatch.PROMOTE, 0x63, 4, 8, dispatch.promotion),
        ("odd data tag retained", 0x161c620, 0x34, 3, 1, lambda x: dispatch.clone_paths(x, tables)),
        ("wrong refcount", 0x161bc50, 7, 4, 8, lambda x: dispatch.drop_paths(x, tables)),
        ("journal clone spill", JOURNAL, 0x119, 4, 8, consumers.encoders),
        ("encoder clone source", ENCODE, 0x54, 2, 8, consumers.encoders),
    ):
        code = b.decode(a)
        index = next(j for j, i in enumerate(code) if i.address == a + off)
        original = code[index]
        changed = bytearray(original.bytes)
        changed[position] ^= bit
        decoded = list(b.decoder.disasm(bytes(changed), original.address))
        require(len(decoded) == 1 and decoded[0].size == original.size, "control encoding")
        try:
            code[index] = decoded[0]
            fn(b)
        except ValueError as exc:
            rejected.append(dict(control=label, pc=hex(a+off), rejection=str(exc)))
        else:
            raise ValueError("survived mutation " + label)
        finally:
            code[index] = original
    for slot, addr, fn in ((0x64df8c0, ODD, reader.producers), (EMPTY + 32, 0x161bce0, dispatch.alternatives),
                           (EVEN + 32, 0x161c3f0, dispatch.linked)):
        pair = b.rela[slot]
        try:
            b.rela[slot] = (8, addr)
            fn(b)
        except ValueError as exc:
            rejected.append(dict(control="substitute pointer", slot=hex(slot), value=hex(addr), rejection=str(exc)))
        else:
            raise ValueError(f"survived pointer mutation {slot:#x}")
        finally:
            b.rela[slot] = pair
    return rejected


def encode(tab):
    # Quote an empty final field so the TSV survives git's whitespace checks.
    return "".join("\t".join(r[:-1] + [r[-1] or '""']) + "\n" for r in tab).encode()


def integration(rows):
    path = WORK / "RE-009-i3910-storage-integration/sites.tsv"
    with path.open(newline="") as stream:
        reader_ = csv.reader(stream, delimiter="\t")
        require(next(reader_) == FIELDS, "integration columns")
        actual = [r for r in reader_ if r[1] in hexes({JOURNAL, ENCODE, DEC}) and r[4].startswith("bytes_")]
    require(len(actual) == 9, "integration sites")
    for row in rows[1:]:
        previous = row[:3] + ["open"] + row[4:6] + [""]
        require(row in actual or previous in actual, "inconsistent integration " + row[2])


def run():
    parser = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    parser.add_argument("--export", type=Path, help="save a new copy of the three static reports")
    parser.add_argument("--integration", action="store_true", help="also compare integration sites if installed")
    args = parser.parse_args()
    inputs()
    b = read_binary()
    sites = consumers.baseline(b)
    decoded = reader.producers(b)
    limits = consumers.decoder(b)
    links = dispatch.linked(b)
    tables = links["tables"]
    clones = dispatch.clone_paths(b, tables)
    report = dict(target_sha256=TARGET, sites=sites, reader=decoded, decoder=limits,
                  linked=links, clones=clones, drops=dispatch.drop_paths(b, tables),
                  alternate_tables=dispatch.alternatives(b), carried=consumers.carried(b),
                  encoders=consumers.encoders(b))
    report["fdes"] = {hex(a): dict(end=hex(b.image.fdes[a]["end"]),
                      sha256=sha(b.image.body(a, b.image.fdes[a]["end"] - a))) for a in sorted(b.visited)}
    bounds, conditional = summary(sites, limits["lengths"], decoded["successful_tables"], clones["returns"], tables)
    if args.integration:
        integration(bounds)
    report["controls"] = negative_controls(b, tables)
    payload = {"records.json": (json.dumps(report, sort_keys=True, indent=2) + "\n").encode(),
               "bounds.tsv": encode(bounds), "conditional.tsv": encode(conditional)}
    if args.export:
        args.export.mkdir(parents=True, exist_ok=True)
    print(f"Linux x86-64 node #115 {TARGET}")
    print("9 Storage sites. 2 fixed, 1 bounded, 6 globally open. 16 conditional cases.")
    print("276 switch cells. 16 numeric returns. 14 diagnostic leaves.")
    print(f"{len(report['fdes'])} decoded FDEs. 56 static clone/drop pairs. {len(report['controls'])} controls rejected.")
    if args.integration:
        print("9 integration site identities checked")
    for name, data in payload.items():
        if args.export:
            (args.export / name).write_bytes(data)
        else:
            require(data == (HERE / name).read_bytes(), "replay mismatch " + name)
        print(sha(data), name)


if __name__ == "__main__":
    run()
