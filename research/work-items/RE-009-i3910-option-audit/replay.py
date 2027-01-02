#!/usr/bin/env python3
"""RE-009 #3910. Run from the repository root with node #115, static only."""
import argparse
import copy
import json
from pathlib import Path
import struct
import sys

from compiler import check, digest
from native_trace import Trace, checkpoint, compression_control, descriptor, profiles, selectors
from place import compare, changes, resolve

sys.path.insert(0, str(Path("research/work-items/RE-009-i3910-storage-integration").resolve()))
from edges import Elf, Registry, SHA

HERE = Path(__file__).resolve().parent


def negative(t, data, records):
    rejected = []

    def reject(label, test):
        try:
            test()
        except ValueError:
            rejected.append(label)
        else:
            raise ValueError("control unexpectedly passed: " + label)

    # These symbol and addend changes are legal relocations in isolation.
    # Their placed code must fail the *unmasked* comparison.
    pc = 0x1697060
    for label, key, off, value in [
        ("wrong C entry", "symbol", 33, "rocksdb_options_create"),
        ("wrong release", "symbol", 280, "strlen"),
        ("wrong literal half", "addend", 212, -4),
    ]:
        source = copy.deepcopy(data["checkpoint"])
        [field] = [f for f in source["fields"] if f["offset"] == off]
        field[key] = value
        bad = resolve(t.e, t.registry, source, pc)[0]
        check(bad != t.constructed[pc] and set(changes(bad, t.constructed[pc])) <= set(range(off, off+4)),
              "bad field did not change only the controlled site")
        rejected.append(label)
    pc = 0x37bee70
    [drop] = [f for f in records["fold"]["relocations"] if f["symbol"] == "OptionsMustOutliveDB"]
    for alt in records["fold"]["cleanup_candidates"]:
        if alt != drop["target"]:
            bad = bytearray(t.constructed[pc])
            off = drop["offset"]
            struct.pack_into("<i", bad, off, int(alt, 16) - pc - off - 4)
            check(bad != t.e.read(pc, len(bad)), "wrong cleanup copy")
            rejected.append("other cleanup " + alt)
    a = data["layout"]
    reject("shift compression byte", lambda: descriptor(t, dict(a, mode=a["mode"]+1)))
    reject("confuse bottom override with no compression",
           lambda: selectors(t, dict(a, inherit=a["none"])))
    for slot, bad, name in [(0x64d7d48, (8, 0x5d2db20), "base delete instead of derived"),
                            (0x64d7d30, (8, 0x61e2ad0), "export instead of create"),
                            (0x64e20d8, (6, 0, "strlen"), "wrong free import")]:
        old = t.e.dyn[slot]
        try:
            t.e.dyn[slot] = bad
            reject(name, lambda: checkpoint(t, a))
        finally:
            t.e.dyn[slot] = old
    return rejected


def native_log(log, measured, layout):
    shards = ["Exchange", "Rpc", "EvmState"]
    expected = []
    for shard in shards:
        p = measured["EvmState" if shard == "EvmState" else "Exchange,Rpc"]
        expected.append(f"open cache={p['cache']} block={p['block']} create={p['create']} "
                        f"write={p['write_buffer']} mode={layout['snappy']} "
                        f"bottom={layout['inherit']} wal={layout['none']}")
        expected.append(f"reloaded mode={layout['snappy']} bottom={layout['inherit']} per-level=0 "
                        f"style={layout['level']} wal={layout['none']} stats=0")
    failure = ["table family=default compression=Snappy", "checkpoint-new distinct=1",
               "checkpoint-create flush=0 error=1", "libc-free error=checkpoint"]
    destroy = [f"delete implementation={layout['implementation']}", "delete wrapper=8"]
    for shard in shards:
        expected += [f"persisted {shard} only=default mode=snappy bottom=inherit per-level=omitted "
                     "wal=off stats=false", "libc-free error=open"]
        if shard == "EvmState":
            expected += failure + destroy + ["adapter EvmState existing-file=err file=retained database=live"]
        expected += failure + ["checkpoint-create flush=0 error=0"] + destroy
        expected.append(f"verified {shard} locked=err nul=err existing=err live=after copy=before")
    check(log.decode().splitlines() == expected, "native observation sequence")


def replay():
    e = Elf()
    r = Registry(e)
    raw = (HERE / "compiler.json").read_bytes()
    data = json.loads(raw)
    records, code, cies = compare(e, r, data)
    trace = Trace(e, r, code)
    a = data["layout"]
    measured = profiles(trace)
    log = (HERE / "native.log").read_bytes()
    native_log(log, measured, a)
    compression = compression_control(trace, data)
    results = dict(target_sha256=SHA, compiler_sha256=digest(raw), native_log_sha256=digest(log),
                   functions=records, profiles=measured, gcc=compression,
                   descriptor=descriptor(trace, a), selectors=selectors(trace, a),
                   checkpoint=checkpoint(trace, a))
    trace.fields(records)
    sites = trace.sites_tsv()
    results.update(instruction_sha256=digest(sites), checked_fdes=trace.hashes,
                   rejected=negative(trace, data, records))
    for item in records.values():
        print(f"{item['start']} raw {item['raw_equal_before']} -> {item['raw_equal_after']}"
              f" fields {len(item['relocations'])} masked after {item['masked_bytes_after']}"
              f" sha256 {item['placed_sha256']}")
        for kind, entry in item["unwind"].items():
            if isinstance(entry, dict):
                print(f"  {kind} {entry['address']} {entry['size']} bytes equal")
    print("Raw instruction witness bodies", len(trace.hashes), "sites", len(trace.sites))
    print("GCC default and -USNAPPY raw", compression["snappy"]["raw_equal"],
          compression["without_snappy"]["raw_equal"], "of", compression["size"],
          "negative residual", compression["without_snappy"]["residual"])
    print("Native log verified, synthetic only", results["native_log_sha256"])
    print("Rejected controls", len(results["rejected"]), "plus all byte positions")
    return {"records.json": (json.dumps(results, indent=2) + "\n").encode(),
            "sites.tsv": sites, "placed.bin": code[0x1697060], "fold.bin": code[0x37bee70],
            "common.bin": b"".join(b for _, b in sorted(cies))}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--emit", type=Path, help="write a fresh comparison to a new private directory")
    args = cli.parse_args()
    outputs = replay()
    if args.emit:
        args.emit.mkdir()
    for name, contents in outputs.items():
        if args.emit:
            (args.emit / name).write_bytes(contents)
        else:
            check((HERE / name).read_bytes() == contents, "stale comparison " + name)
