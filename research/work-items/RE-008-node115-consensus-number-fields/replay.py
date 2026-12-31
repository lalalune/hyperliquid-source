#!/usr/bin/env python3
"""RE-008. Rebuild the four field callers of the #115 decimal pair writers."""
import argparse
import csv
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent / "RE-008-node115-consensus-referenced-helpers"
WRITERS = HERE.parent / "RE-008-node115-consensus-writer-depth"
sys.path.insert(0, str(PRIOR))
from verify_helpers import (ROOT, SHA, Object, Target, MD, X86_OP_IMM, SERDE, PATH,
                            GROUPS, LITERAL, check, check_location, compare, sha, table)
from verify_integer import ARCHIVE, CASES
from references import imports

# Pretty and compact variants use separate key paths. The other targets
# come from the two previously verified itoa and serde_json groups.
KEYS = {0x2e06970: (0x26077c0, 0x25bf330), 0x54282a0: (0x510d230, 0x50a3510)}
EXPECTED = {
    PRIOR / "inventory.tsv": "4b19e2816092f6fbf723c4ba14c4da1a9cb9e0cc7b53e0b97cf25325f9bab8f4",
    PRIOR / "integer.json": "6b77eec7632d19ff82b05cb240305a21571bc57c996521eac3c41ceac10cd7e7",
    WRITERS / "records.json": "cc4028f67686d251a48b502e14c56629356fb9e1738ccfeda0e4ecfb141206fd",
}


def build(dest):
    env = dict(os.environ, CARGO_TARGET_DIR=str(dest), CARGO_BUILD_JOBS="2",
               RUSTFLAGS=f"-Crelocation-model=pie --remap-path-prefix={SERDE}={PATH}")
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                    "--manifest-path", HERE / "Cargo.toml", "--lib", "--", "--emit=obj",
                    "-Cllvm-args=-inlinehint-threshold=400", "-Cllvm-args=-enable-load-pre=false"],
                   cwd=ROOT, env=env, check=True)
    deps = dest / "release/deps"
    args = ["rustc", "+1.95.0", "--edition=2021", "--test", "-L", f"dependency={deps}"]
    for name in ("consensus_number_fields", "serde", "serde_json"):
        lib, = deps.glob(f"lib{name}-*.rlib")
        args += ["--extern", f"{name}={lib}"]
    subprocess.run(args+[HERE / "cases.rs", "-o", dest / "cases"], check=True)
    subprocess.run([dest / "cases", "--test-threads=1"], check=True)
    path, = deps.glob("consensus_number_fields-*.o")
    return Object(path.read_bytes())


def prior_results(target):
    for path, digest in EXPECTED.items():
        check(sha(path.read_bytes()) == digest, path.name)
    inv = {int(r["start"], 16): r for r in csv.DictReader(
        (PRIOR / "inventory.tsv").read_text().splitlines(), delimiter="\t")}
    done = {v for v, r in inv.items() if r["comparison"] not in ("unmapped", "extent-mismatch")}
    for r in json.loads((WRITERS / "records.json").read_bytes())["records"]:
        if r["start"] in inv:
            check(r["comparison"]["relocation_qualified"] and
                  inv[r["start"]]["sha256"] == r["target_body_sha256"], "prior comparison")
            done.add(r["start"])
    check(len(inv) == 300 and len(done) == 238, "scope")
    for va, rec in inv.items():
        check(sha(target.body(va)) == rec["sha256"] and
              len(target.body(va)) == int(rec["length"]), "reference FDE")
    return inv, done


def incoming(target, start, inv, ops):
    result = []
    for raw_pc in inv[start]["caller_pcs"].split(","):
        pc = int(raw_pc, 16)
        row = ops[pc]
        base = int(row["start"], 16)
        ins, = [i for i in MD.disasm(target.body(base), base) if i.address == pc]
        check(ins.mnemonic == "call" and ins.operands[0].type == X86_OP_IMM and
              ins.operands[0].imm == start == int(row["destination"], 16) and
              ins.bytes.hex() == row["target_instruction"], "original caller")
        result.append(dict(caller=base, pc=pc, instruction=ins.bytes.hex()))
    return result


def registered(registry, target, dest, token):
    r = registry[dest]
    rec = r["source_record"]
    symbol = rec.get("symbol", rec.get("source_symbol"))
    check(token in symbol and r["start"] == rec["start"] == dest and
          r["end"] == rec["end"] == target.ends[dest] and
          r["target_body_sha256"] == rec["target_body_sha256"] == sha(target.body(dest)),
          "registered callee")
    return dict(callee_symbol=symbol, callee_sha256=r["target_body_sha256"])


def compact_location(obj, idx, target, dest):
    path = (PATH+"/src/ser.rs").encode()
    (off, typ, add, _, section, value), = obj.relocs(idx)
    check((off, typ) == (0, 1) and obj.body(section)[add+value:add+value+len(path)] == path,
          "compact source pointer")
    check(target.relative[dest] == 0x449ad3 and target.read(".rodata", 0x449ad3, len(path)) == path,
          "compact path pointer")
    check(obj.body(idx) == target.read(".data.rel.ro", dest, 24) ==
          struct.pack("<QQII", 0, len(path), 641, 42), "compact location")
    return dict(source_pointer_addend=add+value, path=path.decode(), location_hex=obj.body(idx).hex(),
                target_relative=[dest, 8, target.relative[dest]])


def bind(obj, idx, target, registry, start, decimal, compact, external):
    pretty_key, compact_key = KEYS[decimal]
    msg, loc, reserve = GROUPS[pretty_key]
    key = ("format_escaped_str_contents", compact_key) if compact else ("serialize_key", pretty_key)
    roles = [key, ("5write", decimal), ("memcpy", 0x64df508), ("literal", msg),
             ("location", loc-24 if compact else loc), ("panic", 0x64df730)]
    roles += [("do_reserve_and_handle", reserve)] * (5 if compact else 2)
    return resolve(obj, idx, target, registry, start, compact, external, roles)


def resolve(obj, idx, target, registry, start, compact, external, roles, definitions=None):
    src = obj.body(idx)
    dst = target.body(start)
    linked = bytearray(src)
    rel, sites = [], []
    for (role, va), (off, kind, add, name, sid, value) in zip(roles, obj.relocs(idx), strict=True):
        check(add == -4 and value == 0 and src[off:off+4] == bytes(4), "RELA")
        detail = {}
        if role == "literal":
            check(kind == 2 and obj.body(sid) == LITERAL ==
                  target.read(".rodata", va, len(LITERAL)), "panic literal")
            detail["literal"] = LITERAL.decode()
        elif role == "location":
            check(kind == 2, "Location kind")
            def lookup():
                return (compact_location(obj, sid, target, va) if compact else
                        check_location(target, va, obj, sid))
            detail = lookup()
            target.relative[va] += 1
            try:
                lookup()
            except ValueError as error:
                check(str(error) in ("compact path pointer", "Location pointer"), "pointer control")
            else:
                raise ValueError("changed path pointer accepted")
            finally:
                target.relative[va] -= 1
        elif role == "prefix":
            check(kind == 2 and obj.body(sid) == b"0x" == target.read(".rodata", va, 2),
                  "hex literal")
            detail["literal"] = "0x"
        elif role == "to_hex_raw":
            check(kind == 9 and role in name and target.relative[va] == 0x2eabb50, "hex GOT")
            detail = registered(registry, target, 0x2eabb50, role)
            detail["relative"] = 0x2eabb50
        elif role == "memcpy":
            check(kind == 9 and name == role and external[va] == (6, 7, role), "memcpy import")
            detail["dynamic"] = list(external[va])
        elif role == "panic":
            check(kind == 9 and name.endswith("5panic") and target.relative[va] == 0x1680e60,
                  "panic GOT")
            detail.update(relative=target.relative[va], callee_sha256=sha(target.body(0x1680e60)))
        else:
            check(kind == 4 and role in name, "direct call")
            # ThinLTO can move the definition into a different archive member.
            owner, section = (obj, sid) if sid else definitions[name]
            local = owner.body(section)
            if role == "serialize_raw":
                check(len(local) == len(target.body(va)) == 260, "hex writer extent")
                detail["callee_sha256"] = sha(target.body(va))
            else:
                detail = registered(registry, target, va, role)
            detail.update(local_length=len(local), local_sha256=sha(local))
            if role == "5write":
                check(local == (PRIOR / "integer.bin").read_bytes(), "decimal source")
        rel.append(dict(offset=off, type=kind, addend=add, width=4))
        sites.append(dict(role=role, destination=va, symbol=name, **detail))
        struct.pack_into("<i", linked, off, va+add-(start+off))
    result = compare(src, dst, rel)
    check(result["relocation_qualified"] and linked == dst, "whole writer")
    bad = bytes([src[0]^1])+src[1:]
    check(not compare(bad, dst, rel)["relocation_qualified"], "opcode control")
    for field in rel:
        bad = bytearray(linked)
        bad[field["offset"]] ^= 1
        check(compare(bad, dst, rel)["relocation_qualified"] and bad != dst, "field control")
    return dict(comparison=result, relocations=rel, sites=sites, linked_sha256=sha(linked))


def run(obj, target, registry, inv, done):
    external = imports(target)
    ops = {int(r["pc"], 16): r for r in table("operands.tsv")}
    dec = json.loads((PRIOR / "integer.json").read_bytes())
    check(dec["target_sha256"] == SHA and dec["archive_sha256"] == ARCHIVE and
          ARCHIVE in (HERE / "Cargo.lock").read_text(), "decimal pin")
    rows, buf, offsets = [], bytearray(), {}
    for decimal, _, _, callers in CASES:
        prev, = [r for r in dec["records"] if r["start"] == decimal]
        for start, off in callers:
            check(start not in done and inv[start]["comparison"] == "unmapped", "credit")
            compact = off == 179
            tag = "compact_number" if compact else "pretty_number"
            dst = target.body(start)
            name, idx = obj.function(tag, len(dst))
            src = obj.body(idx)
            if tag not in offsets:
                offsets[tag] = len(buf)
                buf.extend(src)
            pos = offsets[tag]
            check(buf[pos:pos+len(src)] == src, "source selection")
            bound = bind(obj, idx, target, registry, start, decimal, compact, external)
            check(bound["relocations"][1]["offset"] == off and start+off-1 in prev["reference_pcs"]
                  and bound["sites"][1]["local_sha256"] == prev["source_body_sha256"],
                  "decimal reference")
            rows.append(dict(start=start, end=target.ends[start], name=tag, source_symbol=name,
                             source_offset=pos, source_body_sha256=sha(src), target_body_sha256=sha(dst),
                             callers=incoming(target, start, inv, ops), **bound))
    control, ci = obj.function("direct_number", 251)
    rel = [dict(offset=o, type=k, width=4, addend=a) for o, k, a, *_ in obj.relocs(ci)]
    negative = compare(obj.body(ci), target.body(0x25b0f10), rel)
    check(len(negative["non_relocation_difference_offsets"]) == 10, "direct entry control")
    observed = done | {r["start"] for r in rows}
    coverage = dict(total=len(inv), matched=len(observed), missing=sorted(set(inv)-observed),
                    total_bytes=sum(int(r["length"]) for r in inv.values()),
                    matched_bytes=sum(int(inv[s]["length"]) for s in observed))
    return dict(target_sha256=SHA, records=rows, coverage=coverage,
                control=dict(source_symbol=control, start=0x25b0f10, source_hex=obj.body(ci).hex(),
                             relocations=rel, comparison=negative)), bytes(buf)


def load_registry(addresses):
    doc = json.loads((ROOT / "research/byte-windows.json").read_bytes())
    registry = {r["start"]: r for r in doc["windows"] if r["start"] in addresses}
    checked = {}
    for addr in addresses:
        ref = registry[addr]["relocations"]
        path = ref["path"]
        if path not in checked:
            data = (ROOT / path).read_bytes()
            check(sha(data) == doc["evidence_sha256"][path], path)
            checked[path] = json.loads(data)
        key, pos, _ = ref["pointer"]
        registry[addr]["source_record"] = checked[path][key][pos]
    return registry


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    target = Target()
    inv, done = prior_results(target)
    addresses = {addr for va in KEYS for addr in (*KEYS[va], va, GROUPS[KEYS[va][0]][2])}
    registry = load_registry(addresses)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        result, source = run(build(Path(tmp)), target, registry, inv, done)
    for name, data in [("records.json", (json.dumps(result, indent=2, sort_keys=True)+"\n").encode()),
                       ("bodies.bin", source)]:
        if args.write:
            (HERE / name).write_bytes(data)
        check((HERE / name).read_bytes() == data, name)
        print(name, sha(data))
    rows = result["records"]
    stats = result["coverage"]
    print(SHA, len(rows), "fields", sum(len(r["callers"]) for r in rows), "incoming calls",
          sum(len(r["relocations"]) for r in rows), "RELA fields")
    print({key: sum(r["comparison"][key] for r in rows)
           for key in ("bytes", "raw_equal_bytes", "equal_non_relocation_bytes")})
    print("PASS opcode, displacement and path pointer controls, direct entry differs in 10 non-RELA bytes")
    print({k: v for k, v in stats.items() if k != "missing"})


if __name__ == "__main__":
    main()
