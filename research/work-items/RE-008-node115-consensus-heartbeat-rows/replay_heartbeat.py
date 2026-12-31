#!/usr/bin/env python3
"""RE-008. Rebuild the node #115 heartbeat query's adjacent-key reduction."""
import argparse
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"RE-008-node115-consensus-signature-limbs"))
from replay_limbs import (ROOT, SHA, Target, Object, MD, check, sha, compare, load_registry,
                          registered_body, check_operand, table, prior_results, incoming)
from references import imports

QUERY, SORT, COLLECT, ROW = 0x5a71e20, 0x4d55380, 0x5b72830, 0x5a30130
INSERT, DRIFT, LONG, DEDUP = 0x53eb8e0, 0x4f3ca90, 0x4f4b0f0, 0x5b2cf00
ITER, TREE, SHRINK = 0x5138730, 0x5169120, 0x580ade0
MEMCMP, DRIFT_SLOT = 0x64dfb50, 0x64eb268


def registered_helpers(target):
    # Four placements now have full linked bytes and no relocation table.
    # Compare those entire FDEs directly. Retain the registered relocation
    # comparison for the query and shrink bodies.
    objects = load_registry({QUERY, SHRINK})
    ids = {}
    for va, row in objects.items():
        registered_body(objects, target, va)
        ids[va] = row["id"]
    linked = {ITER, INSERT, DRIFT, LONG}
    doc = json.loads((ROOT/"research/byte-windows.json").read_bytes())
    for row in doc["windows"]:
        va = row["start"]
        if va not in linked:
            continue
        source = row["source"]
        code = (ROOT/source["path"]).read_bytes()
        body = target.body(va)
        pos = source["offset"]
        check(va not in ids and row["target"] == "node115" and row["relocations"] is None
              and source["encoding"] == "binary" and source["length"] == len(body)
              and row["end"] == target.ends[va] and sha(code) == doc["evidence_sha256"][source["path"]]
              and source["body_sha256"] == row["target_body_sha256"] == sha(body)
              and code[pos:pos+len(body)] == body, ("linked helper", hex(va)))
        ids[va] = row["id"]
    check(ids.keys() == linked | {QUERY, SHRINK}, "six registered helpers")
    return ids


def trace(target):
    inv, _ = prior_results(target)
    ops = {int(r["pc"], 16): r for r in table("operands.tsv")}
    edge, = incoming(target, SORT, inv, ops)
    check(edge["caller"] == QUERY and edge["pc"] == QUERY+0xa3, "query to sort")
    known = registered_helpers(target)
    external = imports(target)
    check(external[MEMCMP] == (6, 12, "memcmp") and target.relative[DRIFT_SLOT] == DRIFT,
          "GLOB_DAT and RELATIVE slots")
    # Instruction offsets in the complete target FDEs. Address operands name
    # direct calls or RIP-relative referenced slots, not arbitrary immediates.
    sites = {
        QUERY: [(0xa3, "call", SORT)],
        SORT: [(0x4c, "call", COLLECT), (0x65, "cmp", "rsi, 2"), (0x69, "jae", "0x4d5548a"),
               (0x74, "call", DEDUP), (0x83, "mov", "rdx, qword ptr [rsp + 0x18]"),
               (0x88, "cmp", "rdx, 0x40"), (0x8c, "jbe", "0x4d55447"),
               (0xb3, "call", TREE), (0xb8, "movabs", "rax, 0x8000000000000000"),
               (0xc2, "mov", "qword ptr [rbx], rax"), (0xe4, "xor", "esi, esi"),
               (0xe6, "call", SHRINK), (0x10a, "cmp", "rsi, 0x15"),
               (0x10e, "jae", "0x4d554a7"), (0x11d, "call", INSERT), (0x12f, "call", DRIFT_SLOT)],
        COLLECT: [(0x23, "call", ITER), (0x49, "call", ROW), (0x56, "cmp", "rcx, 3"),
                  (0x5a, "jne", "0x5b728d0"), (0x5f, "call", ITER), (0xe7, "mov", "edi, 0xa0"),
                  (0x1e3, "call", ITER), (0x1f6, "call", ROW), (0x200, "cmp", "rcx, 3"),
                  (0x204, "je", "0x5b72a10")],
        ROW: [(0x3b3, "mov", "qword ptr [r14 + 0x18], 3"),
              (0x3d3, "mov", "qword ptr [r14 + 0x18], 0"),
              (0x44b, "mov", "qword ptr [r14 + 0x18], 1"),
              (0x453, "movsd", "qword ptr [r14 + 0x20], xmm0"),
              (0x46e, "mov", "qword ptr [r14 + 0x18], 2"),
              (0x476, "movsd", "qword ptr [r14 + 0x20], xmm2")],
        INSERT: [(0x3b, "mov", MEMCMP), (0x75, "add", "r14, 0x28"),
                 (0x86, "lea", "rsi, [r14 - 0x28]"), (0x8a, "mov", "edx, 0x14"),
                 (0x92, "call", "rbp"), (0x96, "jns", "0x53eb955")],
        DRIFT: [(0x9e, "call", LONG)],
        LONG: [(0x1c2, "lea", "rdi, [r12 + 0x28]"), (0x1c7, "mov", "edx, 0x14"),
               (0x1cc, "mov", "rsi, r12"), (0x1cf, "call", MEMCMP),
               (0x1d7, "js", "0x4f4b344"), (0x214, "mov", "edx, 0x14"),
               (0x21c, "call", MEMCMP), (0x294, "mov", "edx, 0x14"), (0x29c, "call", MEMCMP),
               (0x5e9, "mov", "edx, 0x14"), (0x5f4, "call", MEMCMP),
               (0x660, "mov", "edx, 0x14"), (0x66b, "call", MEMCMP)],
        DEDUP: [(0x45, "cmp", "r9d, 0xffff"), (0x4c, "je", "0x5b2cf5c"),
                (0x51, "add", "rsi, 0x28"), (0x6a, "movdqu", "xmmword ptr [rsi - 0x28], xmm1"),
                (0x6f, "movups", "xmmword ptr [rsi - 0x50], xmm0"),
                (0x153, "add", "rsi, 0x28"), (0x160, "mov", "qword ptr [rdi + 0x10], rax")],
        TREE: [(0x16, "call", 0x5ad8b40), (0xba, "call", 0x4cff8d0),
               (0x128, "call", INSERT)],
        ITER: [], SHRINK: [],
    }
    result = []
    for va, checks in sites.items():
        raw = target.body(va)
        ins = {i.address-va: i for i in MD.disasm(raw, va)}
        evidence = []
        for pos, mnemonic, operand in checks:
            i = ins[pos]
            check(i.mnemonic == mnemonic, hex(i.address))
            if isinstance(operand, int):
                typ = 9 if operand in (MEMCMP, DRIFT_SLOT) else 4
                check_operand(i, typ, i.size-4, operand)
            else:
                check(i.op_str == operand, (hex(i.address), i.op_str))
            evidence.append([i.address, i.bytes.hex(), i.mnemonic, i.op_str])
        record = dict(start=va, end=target.ends[va], sha256=sha(raw), instructions=evidence)
        if va in known:
            record["registered"] = known[va]
        result.append(record)
    return result


def build(dest, target):
    env = dict(os.environ, CARGO_BUILD_JOBS="2", CARGO_HOME=str(dest/"empty"),
               CARGO_TARGET_DIR=str(dest), CARGO_PROFILE_RELEASE_LTO="thin",
               CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS="true")
    args = ["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
            "--manifest-path", ROOT/"src/node115-consensus/Cargo.toml",
            "--test", "heartbeat_rows", "--", "-Csave-temps"]
    subprocess.run(args, env=env, cwd=ROOT, check=True)
    folder = dest/"release/deps"
    binary, = [p for p in folder.glob("heartbeat_rows-*") if p.is_file() and os.access(p, os.X_OK)]
    subprocess.run([binary, "--test-threads=1"], cwd=dest, check=True)
    functions, edges = {}, {}
    for path in sorted(folder.glob("heartbeat_rows-*.heartbeat_rows.*.rcgu.o")):
        obj = Object(path.read_bytes())
        for name, kind, idx, value, size in obj.syms:
            if kind != 2:
                continue
            if "8dedup_by17h" in name:
                check(value == 0 and name not in functions and size == 357 and
                      obj.function(name, size) == (name, idx) and
                      ".rela"+obj.names[idx] not in obj.idx, "whole section without RELA")
                functions[name] = obj.body(idx)
            if "query_heartbeat_rows17h" in name:
                for off, typ, add, token, _, symval in obj.relocs(idx):
                    if "8dedup_by17h" not in token:
                        continue
                    check(typ == 4 and add == -4 and not symval and
                          obj.body(idx)[off-1:off+4] == bytes.fromhex("e800000000"), "local call")
                    check(token not in edges, "duplicated local edge")
                    edges[token] = dict(caller=name, offset=off, type=typ, addend=add)
    check(len(functions) == 5 and functions.keys() == edges.keys(), "production monomorphs")
    code, = set(functions.values())
    dst = target.body(DEDUP)
    result = compare(code, dst, [])
    check(result["raw_equal"], "whole FDE raw")
    for offset in (0x4c, 0x54, 0x6a, 0x160):
        damaged = bytearray(code)
        damaged[offset] ^= 1
        check(not compare(damaged, dst, [])["relocation_qualified"], "mutation control")
    record = dict(name="heartbeat Vec::dedup_by", start=DEDUP, end=target.ends[DEDUP],
                  source_body_sha256=sha(code), target_body_sha256=sha(dst), source_offset=0,
                  relocations=[], comparison=result, local_calls=dict(sorted(edges.items())))
    return record, code


def call_shape(data):
    # The Rust crate disambiguator changes when unrelated crate inputs change.
    # Compare all five edges by complete symbol stem and relocation site.
    doc = json.loads(data)
    row, = doc["records"]
    edges = row["local_calls"]
    check(len(edges) == len({edge["caller"] for edge in edges.values()}) == 5, "distinct callers")
    sites = []
    for name, edge in edges.items():
        check(re.fullmatch(r"_ZN5alloc3vec16Vec\$LT\$T\$C\$A\$GT\$8dedup_by17h[0-9a-f]{16}E", name)
              and re.fullmatch(r"_ZN17node115_consensus9heartbeat20query_heartbeat_rows17h[0-9a-f]{16}E",
                               edge["caller"]), "heartbeat symbol")
        check(set(edge) == {"caller", "offset", "type", "addend"}, "edge fields")
        sites.append((edge["offset"], edge["type"], edge["addend"]))
    row["local_calls"] = sorted(sites)
    return doc


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    target = Target()
    chain = trace(target)
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        row, code = build(Path(tmp), target)
    doc = dict(target_sha256=SHA, records=[row], chain=chain, drift_slot=[DRIFT_SLOT, DRIFT],
               memcmp_slot=[MEMCMP, 6, 12, "memcmp"])
    for name, data in [("records.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()), ("bodies.bin", code)]:
        path = HERE/name
        if args.write:
            path.write_bytes(data)
        saved = path.read_bytes()
        if name == "records.json":
            check(call_shape(saved) == call_shape(data), "call sites and target evidence")
            print("Archived", name, sha(saved))
            print("Rebuilt", name, sha(data))
        else:
            check(saved == data, name)
            print(name, sha(data))
    print("RE-008", SHA)
    print(sum(len(r["instructions"]) for r in chain), "instructions in", len(chain), "FDEs")
    print("PASS 5 production callers, 357/357 raw bytes at 0x5b2cf00, no masks, 4 mutation controls")


if __name__ == "__main__":
    main()
