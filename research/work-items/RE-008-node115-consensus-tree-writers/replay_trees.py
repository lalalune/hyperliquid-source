#!/usr/bin/env python3
"""RE-008. Rebuild the tree specializations reached by the #115 consensus encoders."""
import argparse
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent/"RE-008-node115-consensus-timeout-writers"
sys.path.insert(0, str(PRIOR))
from replay_timed import (ROOT, SHA, MD, Object, Target, check, sha, compare, depth, DEPTH,
                          table, prior_results, load_registry, registered_body)
from replay_limbs import incoming, check_operand
from verify import VA, SLOTS, LOCATIONS, location

PINS = {
    **depth.PINS,
    DEPTH/"queues.rs": "bbd34dd336e417aed918005b065943da7ce9d5d056004fa3bf56d6aa10c0e360",
    DEPTH/"writers.rs": "9a69d0ca39ea9238328ea6ed57a8020c5c384631c819bf8344ff44665411bfa5",
    PRIOR/"records.json": "7652a8e6d2557711841becf6954bfd8b7081c2cca326d413ca330f29bf29d010",
}
FLAGS = [flag for flag in depth.FLAGS if not flag.startswith("-Ccodegen-units=")] + [
    "--crate-type=bin", "-Crelocation-model=pie", "-Ccodegen-units=2", "-Clto=thin",
    "--emit=obj", depth.SOURCE]
TREE = "ascend_site unwrap next_site unwrap"
COUNT = "add_site overflow"
# Container, writer, target, and ordered operand roles. An empty role list
# denotes a comparison with different extents. It gets no alignment or mask.
CASES = {
    "write_tree": ("BTreeMapAhj14_y", "9VecWriter", 0x51ff790, "compact address compact "+TREE),
    "write_set": ("BTreeSetAhj14_", "9VecWriter", 0x542d2c0, "compact address "+TREE),
    "count_set": ("BTreeSetAhj14_", "10SizeWriter", 0x542d860, "compact_size "+TREE+" "+COUNT),
    "timeout_ref": ("BTreeMapAhj14_Ty", "8RefCount", 0x5200e60, "borrow round "+TREE+" "+COUNT),
    "count_tree": ("BTreeMapAhj14_y", "10SizeWriter", 0x5200190, ""),
    "cert_write": ("BTreeMapAhj14_Nt", "9VecWriter", 0x51ffaa0, ""),
    "cert_count": ("BTreeMapAhj14_Nt", "10SizeWriter", 0x5201150, ""),
    "cert_ref": ("BTreeMapAhj14_Nt", "8RefCount", 0x51ff410, ""),
    "timeout_write": ("BTreeMapAhj14_Ty", "9VecWriter", 0x51ffde0, ""),
    "timeout_count": ("BTreeMapAhj14_Ty", "10SizeWriter", 0x5200810, ""),
}
LOCAL = {"compact": (VA["compact"], "7compact", "9VecWriter"),
         "address": (VA["address"], "7address", "9VecWriter"),
         "compact_size": (VA["compact_size"], "7compact", "10SizeWriter"),
         "borrow": (0x5822850, "7compact", "10SizeWriter"),
         "round": (0x542cb90, "12encode_round", "8RefCount")}
COUNTERS = {"count_tree": "compact_size address_size compact_size "+TREE,
            "timeout_count": "compact_size address_size round_size "+TREE}
LOCAL.update(address_size=(VA["address_size"], "7address", "10SizeWriter"),
             round_size=(0x542c7d0, "12encode_round", "10SizeWriter"))
PANIC = {"unwrap": "unwrap_failed", "overflow": "panic_const_add_overflow"}


def associated(src):
    # Preserve the checked-add source coordinates. Only move the address
    # operation. Keep both status callers so the call ABI remains visible.
    start = src.index("#[inline(never)]\npub fn address")
    end = src.index("#[inline(never)]\npub fn word32", start)
    src = src[:start]+src[end:]
    check(src.count("address(a, ") == 3, "fixed key calls")
    src = src.replace("address(a, ", "BTreeMap::<[u8; 20], u64>::address(a, ")
    last = "        timeout_ref as *const (),"
    check(src.count(last) == 1, "status roots")
    src = src.replace(last, last+"\n        count as *const (),\n        write_status as *const (),")
    return src+"\n"+(HERE/"map_address.rs").read_text()


def build(folder, with_address):
    src = (depth.HERE/"write.rs").read_text()
    tail = "self.1.encode(enc)?;\n        Ok(())"
    check(src.count(tail) == 1, "tuple result")
    src = src.replace(tail, "self.1.encode(enc)")
    queue = (DEPTH/"queues.rs").read_text()
    fields = "pub struct Words<'a> {\n    pub s: [u64; 4],\n    pub r: [u64; 4],"
    initializer = "            s: self.s,\n            recovery: &self.recovery,"
    check(queue.count(fields) == queue.count(initializer) == 1, "signature view")
    # Express the observed 0,32,64 offsets directly, retaining all offset assertions.
    queue = queue.replace(fields, "#[repr(C)]\npub struct Words<'a> {\n    pub r: [u64; 4],\n    pub s: [u64; 4],")
    queue = queue.replace(initializer, "            recovery: &self.recovery,\n            s: self.s,")
    dest = folder/depth.SOURCE
    dest.parent.mkdir(parents=True)
    unit = "\n".join([src, (DEPTH/"writers.rs").read_text(), queue, (HERE/"maps.rs").read_text()])
    dest.write_text(associated(unit) if with_address else unit)
    for path in (depth.PACKED, HERE/"map_cases.rs"):
        shutil.copyfile(path, dest.with_name(path.name))
    env = dict(os.environ, RUSTC_BOOTSTRAP="cs_bincode_enc")
    subprocess.run(FLAGS, cwd=folder, env=env, check=True)
    units = [Object(p.read_bytes()) for p in sorted(folder.glob("cs_bincode_enc.cs_bincode_enc.*.rcgu.o"))]
    check(len(units) == 2, "ThinLTO units")
    tests = FLAGS[:-2]+["--test", depth.SOURCE, "-o", "cases"]
    subprocess.run(tests, cwd=folder, env=env, check=True)
    subprocess.run([folder/"cases", "--test-threads=1"], cwd=folder, check=True)
    return units, dict(flags=FLAGS, tests=tests, source_sha256=sha(dest.read_bytes()))


def find(units, *tokens):
    match, = [(unit, n, j) for unit in units for n, k, j, v, size in unit.syms
              if k == 2 and all(part in n for part in tokens) and v == 0
              and unit.names[j].startswith(".text.") and size == len(unit.body(j))]
    return match


def bind(t, units, obj, idx, start, roles, data):
    src, dst = obj.body(idx), t.body(start)
    linked = bytearray(src)
    ins = {i.address+i.size-start: i for i in MD.disasm(dst, start)}
    rel, sites = [], []
    for role, (off, kind, add, sym, sid, val) in zip(roles.split(), obj.relocs(idx), strict=True):
        check(add == -4 and val == 0 and src[off:off+4] == bytes(4), "RELA field")
        i = ins[off+4]
        info = {}
        if role in LOCATIONS:
            addr = VA[role]
            check(kind == 2 and i.mnemonic == "lea" and sid != 0, "Location operand")
            site = location(obj, sid, t, role)
            if role not in data:
                t.relative[addr] ^= 1
                try:
                    location(obj, sid, t, role)
                except ValueError as exc:
                    check(str(exc) == "Location relative pointer", "pointer control")
                else:
                    raise ValueError("changed Location accepted")
                finally:
                    t.relative[addr] ^= 1
            check(data.setdefault(role, site) == site, "Location consistency")
        elif role in PANIC:
            addr = VA[role]
            check(kind == 9 and not sid and sym.endswith(PANIC[role]) and i.mnemonic == "call"
                  and t.relative[addr] == SLOTS[addr], "panic GOT")
            info["resolved"] = SLOTS[addr]
        else:
            addr, token, writer = LOCAL[role]
            child, name, index = find(units, token, writer)
            check(kind == 4 and sym.removeprefix(".text.") == name and
                  (not sid or (obj is child and index == sid)), "callee specialization")
            info.update(resolved=addr, local_bytes=len(child.body(index)), local_sha256=sha(child.body(index)))
        check_operand(i, kind, start+off-i.address, addr)
        struct.pack_into("<i", linked, off, addr+add-start-off)
        sites.append(dict(pc=i.address, destination=addr, role=role, symbol=sym, **info))
        rel.append(dict(offset=off, type=kind, width=4, addend=add))
    result = compare(src, dst, rel)
    check(result["relocation_qualified"] and linked == dst, hex(start))
    for r in rel:
        bad = bytearray(dst)
        bad[r["offset"]] ^= 1
        check(compare(src, bad, rel)["relocation_qualified"] and linked != bad, "operand control")
    check(not compare(src, bytes([dst[0]^1])+dst[1:], rel)["relocation_qualified"], "opcode control")
    return dict(comparison=result, linked_sha256=sha(linked), relocations=rel, sites=sites)


def evaluate(t, units, build_info, with_address):
    inv, _ = prior_results(t)
    ops = {int(r["pc"], 16): r for r in table("operands.tsv")}
    pending = set(json.loads((PRIOR/"records.json").read_bytes())["coverage"]["missing"])
    check(len(pending) == 21 and pending <= inv.keys(), "baseline")
    records, gaps, data, blobs = [], [], {}, bytearray()
    for name, (container, writer, start, roles) in CASES.items():
        if with_address and name in COUNTERS:
            roles = COUNTERS[name]
        check(start in pending, name)
        obj, symbol, idx = find(units, container, "6Encode6encode", writer)
        src, dst = obj.body(idx), t.body(start)
        r = dict(name=name, start=start, end=t.ends[start], source_symbol=symbol,
                 target_body_sha256=sha(dst), source_body_sha256=sha(src),
                 callers=incoming(t, start, inv, ops))
        if not roles:
            check(len(src) != len(dst), name+" needs new comparison")
            gaps.append(dict(**r, source_hex=src.hex(), comparison_mode="extent-mismatch",
                             object_relocations=list(obj.relocs(idx))))
            continue
        r.update(bind(t, units, obj, idx, start, roles, data), source_offset=len(blobs))
        records.append(r)
        pending.remove(start)
        blobs.extend(src)
    dests = {s["resolved"] for r in records for s in r["sites"] if "resolved" in s}
    reg = load_registry(dests)
    for va in dests:
        registered_body(reg, t, va)
    coverage = dict(total=len(inv), matched=len(inv)-len(pending), missing=sorted(pending),
                    total_bytes=sum(len(t.body(a)) for a in inv),
                    matched_bytes=sum(len(t.body(a)) for a in inv.keys()-pending))
    return dict(target_sha256=SHA, build=build_info, records=records, gaps=gaps, locations=data,
                callees={hex(v): reg[v]["id"] for v in sorted(reg)}, coverage=coverage), blobs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--associated", action="store_true", help="include the map address comparison")
    args = ap.parse_args()
    for path, digest in PINS.items():
        check(sha(path.read_bytes()) == digest, path.name)
    target = Target()
    (ROOT/"work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as folder:
        units, build_info = build(Path(folder), args.associated)
    doc, blobs = evaluate(target, units, build_info, args.associated)
    names = ("associated.json", "associated.bin") if args.associated else ("records.json", "bodies.bin")
    for name, data in [(names[0], (json.dumps(doc, indent=2)+"\n").encode()), (names[1], blobs)]:
        path = HERE/name
        if args.write and not path.exists():
            path.write_bytes(data)
        check(path.read_bytes() == data, name)
    print("node #115", SHA)
    for r in doc["records"]:
        print(f'{r["start"]:#x} {r["name"]} raw {r["comparison"]["raw_equal_bytes"]}/'
              f'{r["end"]-r["start"]} RELAs {len(r["sites"])} full layout equal')
    for r in doc["gaps"]:
        print(f'{r["start"]:#x} {r["name"]} unequal extent {len(r["source_hex"])//2}/{r["end"]-r["start"]}')
    print(len(blobs), "bytes,", len(doc["callees"]), "registered callees,", len(doc["locations"]),
          "Locations, opcode, displacement and pointer controls rejected")
    print({k: v for k, v in doc["coverage"].items() if k != "missing"})


if __name__ == "__main__":
    main()
