#!/usr/bin/env python3
"""RE-008. Compile the timed signer queue and round encoders for offline comparison."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

OUT = Path(__file__).resolve().parent
BASE = "RE-008-node115-consensus-"
sys.path.insert(0, str(OUT.parent / (BASE+"signature-limbs")))
from replay_limbs import (ROOT, SHA, MD, Target, Object, check, sha, compare, prior_results,
                          X86_OP_IMM, table)
sys.path.insert(0, str(OUT.parent / (BASE+"attachment-reader")))
from linked_inputs import load_registry, registered_body

# The earlier number-field and writer packets both use the module name replay.
DEPTH = OUT.parent / (BASE+"writer-depth")
spec = importlib.util.spec_from_file_location("writer_depth", DEPTH/"replay.py")
depth = importlib.util.module_from_spec(spec)
spec.loader.exec_module(depth)
PRIOR = OUT.parent / (BASE+"attachment-reader") / "records.json"
PINS = {
    **depth.PINS,
    DEPTH/"queues.rs": "bbd34dd336e417aed918005b065943da7ce9d5d056004fa3bf56d6aa10c0e360",
    DEPTH/"writers.rs": "9a69d0ca39ea9238328ea6ed57a8020c5c384631c819bf8344ff44665411bfa5",
    DEPTH/"queue_tests.rs": "889350e144ef9562c98e621ebafb029c9812181fc7e33b9b5b0c5c8dd12570d4",
    DEPTH/"timeout.json": "5e4fc8a7ecdd34451dc9968be0b3ff061e1ba7d5b3a16354bafff075c4f03762",
    PRIOR: "30f33a4883a39979a455af0ddb17796d081702d9531dce0226a873de5e4536d6",
}
CASES = {
    "tc_buffer": (0x58263c0, "queue", "compact_buffer compact_buffer sig_buffer reserve"),
    "tc_count": (0x58267a0, "queue", "compact_count compact_count sig_count add_site overflow"),
    "tc_borrow": (0x5827c90, "borrowed", "queue_compact queue_compact sig_borrow add_site overflow"),
    "round_count": (0x542c7d0, "queue", "compact_count sig_count"),
    "round_ref": (0x542cb90, "borrowed", "queue_compact sig_borrow"),
}
PARENTS = {"round_count": (0x5200810, 0x249), "round_ref": (0x5200e60, 0x250)}


def build(temp, mode):
    src = (depth.HERE/"write.rs").read_text()
    start = src.index("impl<A: Encode, B: Encode> Encode for (A, B)")
    old = "self.1.encode(enc)?;\n        Ok(())"
    check(old in src[start:], "tuple tail")
    src = src[:start]+src[start:].replace(old, "self.1.encode(enc)", 1)
    queue = (DEPTH/"queues.rs").read_text()
    old = "            s: self.s,\n            recovery: &self.recovery,"
    check(queue.count(old) == 1, "signature initializer")
    queue = queue.replace(old, "            recovery: &self.recovery,\n            s: self.s,")
    flags = depth.FLAGS+depth.LIB[:3]+["-Zrandomize-layout", "-Zlayout-seed=10"]
    if mode == "borrowed":
        old = "        enc.writer().write_u64(*self)?;"
        check(src.count(old) == 1, "u64 load")
        src = src.replace(old, "        let value = *self;\n        enc.writer().write_u64(value)?;")
        flags.append("-Zmutable-noalias=no")
    dest = temp/depth.SOURCE
    dest.parent.mkdir(parents=True)
    dest.write_text("\n".join([src, (DEPTH/"writers.rs").read_text(), queue,
                                (OUT/"rounds.rs").read_text()]))
    shutil.copyfile(depth.PACKED, dest.with_name(depth.PACKED.name))
    flags += ["--emit=obj=writers.o,link=libwriters.rlib", depth.SOURCE]
    subprocess.run(flags, cwd=temp, env=dict(os.environ, RUSTC_BOOTSTRAP="cs_bincode_enc"), check=True)
    raw = (temp/"writers.o").read_bytes()
    member, = [s for s in subprocess.check_output(["ar", "t", "libwriters.rlib"], cwd=temp,
                                                  text=True).splitlines() if s.endswith(".o")]
    check(raw == subprocess.check_output(["ar", "p", "libwriters.rlib", member], cwd=temp),
          "test archive object")
    (temp/"cases.rs").write_text((DEPTH/"queue_tests.rs").read_text()+"\n"+(OUT/"cases.rs").read_text())
    subprocess.run(depth.FLAGS[:4]+["--test", "--extern", "cs_bincode_enc=libwriters.rlib",
                                    "cases.rs", "-o", "cases"], cwd=temp, check=True)
    subprocess.run(["./cases", "--test-threads=1"], cwd=temp, check=True)
    return Object(raw), dict(flags=flags, source_sha256=sha(dest.read_bytes()), object_sha256=sha(raw))


def check_callees(rows, target):
    addresses = {s["resolved"] for r in rows for s in r["sites"] if "callee_sha256" in s}
    check(len(addresses) == 8, "callee set")
    registry = load_registry(addresses)
    for va, window in registry.items():
        if va == 0x59681d0:
            source = window["source"]
            check(source["encoding"] == "hex" and source["offset"] == 0, "signature source")
            code = bytes.fromhex((ROOT/source["path"]).read_text())[:len(target.body(va))]
            check(sha(code) == source["body_sha256"] and window["end"] == target.ends[va]
                  and sha(target.body(va)) == window["target_body_sha256"]
                  and compare(code, target.body(va), window["source_record"]["relocations"])
                  ["relocation_qualified"], "signature writer")
        else:
            registered_body(registry, target, va)
    return {hex(v): w["id"] for v, w in sorted(registry.items())}


def evaluate(objects, target):
    inv, _ = prior_results(target)
    ops = {int(r["pc"], 16): r for r in table("operands.tsv")}
    pending = set(json.loads(PRIOR.read_bytes())["coverage"]["missing"])
    earlier = {r["name"]: r for r in json.loads((DEPTH/"timeout.json").read_bytes())["records"]}
    check(len(pending) == 24 and pending <= inv.keys(), "direct baseline")
    records, blobs = [], bytearray()
    for name, (start, mode, roles) in CASES.items():
        obj = objects[mode]
        dst = target.body(start)
        if name in PARENTS:
            symbol, idx = obj.function(name, len(dst))
        else:
            symbol, idx = depth.select(obj, mode, name, len(dst))
            old = earlier[name]
            check(old["start"] == start and old["target_body_sha256"] == sha(dst) and
                  not old["comparison"]["relocation_qualified"], "original failed candidate")
        src = obj.body(idx)
        sites, rel = depth.bind(obj, idx, target, start, roles)
        result = compare(src, dst, rel)
        linked = depth.fixed_code(start, src, sites, rel)
        check(result["relocation_qualified"] and linked == dst, name)
        for r in rel:
            bad = bytearray(dst)
            bad[r["offset"]] ^= 1
            check(compare(src, bad, rel)["relocation_qualified"] and linked != bad, "displaced operand")
        check(not compare(bytes([src[0]^1])+src[1:], dst, rel)["relocation_qualified"], "opcode")
        row = dict(name=name, start=start, end=target.ends[start], build=mode, source_symbol=symbol,
                   source_offset=len(blobs), source_body_sha256=sha(src), target_body_sha256=sha(dst),
                   comparison=result, relocations=rel, sites=sites, linked_sha256=sha(linked))
        if name in PARENTS:
            base, delta = PARENTS[name]
            code = target.body(base)
            parent = dict(start=base, target_body_sha256=sha(code))
            depth.incoming(target, parent, inv, ops, name)
            call, = [i for i in MD.disasm(code, base) if i.address == base+delta]
            check(base in pending and start not in inv and call.mnemonic == "call"
                  and call.operands[0].type == X86_OP_IMM and call.operands[0].imm == start,
                  "nested round call")
            row["caller"] = dict(**parent, pc=call.address, instruction=call.bytes.hex(), destination=start)
        else:
            depth.incoming(target, row, inv, ops, name)
            pending.remove(start)
        records.append(row)
        blobs.extend(src)
    coverage = dict(total=len(inv), matched=len(inv)-len(pending), missing=sorted(pending),
                    total_bytes=sum(len(target.body(a)) for a in inv),
                    matched_bytes=sum(len(target.body(a)) for a in inv.keys()-pending))
    return records, coverage, blobs


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    for path, digest in PINS.items():
        check(sha(path.read_bytes()) == digest, path.name)
    target = Target()
    objects, builds = {}, {}
    (ROOT/"work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as folder:
        for mode in ("queue", "borrowed"):
            objects[mode], builds[mode] = build(Path(folder)/mode, mode)
    rows, coverage, blobs = evaluate(objects, target)
    doc = dict(target_sha256=SHA, builds=builds, records=rows, coverage=coverage,
               callees=check_callees(rows, target))
    for name, data in [("records.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()), ("bodies.bin", blobs)]:
        path = OUT/name
        if args.write and not path.exists():
            path.write_bytes(data)
        check(path.read_bytes() == data, name)
    print("node #115", SHA)
    for r in rows:
        print(f'{r["start"]:#x} {r["name"]} raw {r["comparison"]["raw_equal_bytes"]}/'
              f'{r["end"]-r["start"]} RELA {len(r["sites"])} full layout equal')
    print(len(rows), "FDEs,", len(blobs), "bytes,", sum(len(r["sites"]) for r in rows),
          "operands, 8 registered callees verified, opcode and displacement controls rejected")
    print("Direct comparisons", coverage["matched"], "/ 300,", coverage["matched_bytes"], "/ 121063 bytes")


if __name__ == "__main__":
    main()
