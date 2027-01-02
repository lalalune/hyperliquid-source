#!/usr/bin/env python3
"""RE-008. Offline writer, destructor and vtable-prefix comparisons on #115."""
import argparse
import csv
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

THIS = Path(__file__).resolve().parent
PRIOR = THIS.parent / "RE-008-node115-consensus-referenced-helpers"
sys.path.insert(0, str(PRIOR))
from verify_helpers import table
from verify import (ROOT, SHA, HERE, MD, FLAGS, LIB, SOURCE, Target, Object,
                    X86_OP_IMM, X86_OP_MEM, X86_REG_RIP, check, compare, sha, location)
from references import describe, imports

PACKED = ROOT / "src/node115-certificate-caller/src/packed_time.rs"
PINS = {
    PRIOR / "inventory.tsv": "4b19e2816092f6fbf723c4ba14c4da1a9cb9e0cc7b53e0b97cf25325f9bab8f4",
    HERE / "write.rs": "f022fc2bf5b51c90f8de29c405028e4f04a6a31d3df4ee79321cc036947e6805",
    PACKED: "205183918feb8cb0b1b3c5513481ade58139b455f751d2e1d1b4ca26ab181f7a",
}

# Logical role -> entire FDE, comparison unit, symbol selector, outgoing roles.
# A wrapper relocation selects each of the three generic timestamp instances.
BODIES = {
    "borrow": (0x4ecaa90, "writer", "time_borrow", "compact_borrow word_borrow"),
    "buffer": (0x4ecaba0, "writer", "time_buf", "compact_buffer word_buffer"),
    "count": (0x4ecacb0, "writer", "time_count", "compact_count word_count"),
    "qc_buffer": (0x58265d0, "queue", "qc_buffer", "compact_buffer sig_buffer reserve"),
    "qc_count": (0x58275b0, "queue", "qc_count", "compact_count sig_count add_site overflow"),
    "qc_borrow": (0x5827400, "borrowed", "qc_borrow", "queue_compact sig_borrow add_site overflow"),
    "shared": (0x4f35160, "pic", "..Envelope$", "envelope_slot"),
    "block_a": (0x4f35b70, "main", "..Block$", "free parent_a"),
    "qc": (0x5953240, "tree", "..Qc$", "free next"),
    "tc": (0x59532f0, "tree", "..Timeout$", "free next map free rows unwind panic"),
    "hashes": (0x5958390, "main", "..vec..Vec", "free"),
    "entries": (0x5a437d0, "pic", "..Entries$", "bytes_slot free"),
    "block_b": (0x5a59ae0, "main", "..Block$", "free parent_b"),
    "rows": (0x594d010, "tree", "..Rows$", "map free"),
    "envelope": (0x5a8d7c0, "arc", "drop_slow", "free parent_b optional free optional free unwind panic"),
    "optional": (0x5a59df0, "arc", "option..Option", "free parent_b free next prior_qc unwind panic"),
}
for suffix, parent, tc, opt, rows in [
        ("a", 0x4f34080, 0x4f33110, 0x4f34d30, 0x4f2fc00),
        ("b", 0x5a4fc50, 0x5a4c3b0, 0x5a54600, 0x5a44710)]:
    BODIES["parent_"+suffix] = (parent, "main", "..Parent$",
                               f"tc_{suffix} free next next option_{suffix} unwind panic")
    BODIES["tc_"+suffix] = (tc, "main", "..Timeout$",
                           f"free next map free rows_{suffix} unwind panic")
    BODIES["option_"+suffix] = (opt, "main", "option..Option", "free next")
    BODIES["rows_"+suffix] = (rows, "main", "..Rows$", "map free")

# Source ABI identities, not just matching operand widths. A zero section
# denotes an external symbol in that compilation unit.
EXTRA = {
    "compact_borrow": (0x5822850, "7compact", 149),
    "compact_buffer": (0x5822910, "7compact", 644),
    "compact_count": (0x5822b90, "7compact", 149),
    "word_borrow": (0x5822160, "ref_word32", 120),
    "word_buffer": (0x5821f30, "6word32", 422),
    "word_count": (0x58220e0, "6word32", 119),
    "queue_compact": (0x5822850, "7compact", 146),
    "sig_buffer": (0x59681d0, "13SignatureView", 354),
    "sig_count": (0x5967f70, "5Words", 302),
    "sig_borrow": (0x59680a0, "5Words", 314),
    "reserve": (0x5963a10, "do_reserve_and_handle", None),
    "next": (0x51dda90, "dying_next", None),
    "map": (0x524e570, "btree..map..BTreeMap", None),
    "prior_qc": (0x5a4c300, "..Qc$", 171),
    "unwind": (0x63f0a50, "_Unwind_Resume", 0),
}
INDIRECT = {
    "overflow": (0x64df520, 0x1681da0, "panic_const_add_overflow", 0),
    "free": (0x64df4a0, 0x635de30, "_rjem_sdallocx", 0),
    "panic": (0x64df4c0, 0x1680cab, "panic_in_cleanup", 0),
    "bytes_slot": (0x64e4cb8, 0x5a8e7c0, "drop_slow", 57),
    "envelope_slot": (0x64e4f98, 0x5a8d7c0, "drop_slow", 160),
}
# First word of the target object vtable, then dynamic object size.
TABLES = {"shared": (0x649fe78, 8), "block_a": (0x649feb8, 376),
          "qc": (0x64b6aa0, 104), "hashes": (0x64b6b20, 24),
          "tc": (0x64b6c80, 144), "block_b": (0x64ba9f0, 376)}


def build(temp, cargo_output):
    """Link no captured code. Only the independent Rust tests are executed."""
    for f, digest in PINS.items():
        check(sha(f.read_bytes()) == digest, f.name)
    dest = temp / SOURCE
    dest.parent.mkdir(parents=True)
    dest.write_bytes((HERE / "write.rs").read_bytes()+b"\n"+(THIS / "writers.rs").read_bytes())
    shutil.copyfile(PACKED, dest.with_name(PACKED.name))
    shutil.copyfile(THIS / "cleanup.rs", temp / "cleanup.rs")
    subprocess.run(FLAGS + LIB, cwd=temp, check=True)
    subprocess.run(FLAGS + ["--test", SOURCE, "-o", "test_writers"], cwd=temp, check=True)
    subprocess.run(["./test_writers"], cwd=temp, check=True)
    # Build the allocator and its native archive from the offline lock.
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
                    "--manifest-path", str(THIS / "Cargo.toml"), "--target-dir", str(cargo_output)],
                   env=dict(os.environ, CARGO_BUILD_JOBS="2"), cwd=ROOT, check=True)
    deps = cargo_output / "release/deps"
    allocator, = sorted(deps.glob("libtikv_jemallocator-*.rlib"))
    dep = ["-Ldependency="+str(deps), "--extern", "tikv_jemallocator="+str(allocator)]
    objects = {"writer": Object((temp / "writers.o").read_bytes())}
    # The layout experiment applies to this rustc subprocess only. Reject
    # a candidate at compile time unless all observed field offsets hold.
    dest.write_bytes(dest.read_bytes()+b"\n"+(THIS / "queues.rs").read_bytes())
    for mode, extra in [("queue", []), ("borrowed", ["-Zmutable-noalias=no"])]:
        env = dict(os.environ, RUSTC_BOOTSTRAP="cs_bincode_enc")
        args = FLAGS+["-Zrandomize-layout", "-Zlayout-seed=10"]+extra
        lib = "lib"+mode+".rlib"
        subprocess.run(args+LIB[:3]+["--emit=obj="+mode+".o,link="+lib, SOURCE],
                       cwd=temp, env=env, check=True)
        objects[mode] = Object((temp / (mode+".o")).read_bytes())
        subprocess.run(FLAGS[:4]+["--test", "--extern", "cs_bincode_enc="+lib,
                                  str(THIS / "queue_tests.rs"), "-o", "test_"+mode],
                       cwd=temp, check=True)
        subprocess.run(["./test_"+mode], cwd=temp, check=True)
    for name, options in [
            ("pic", ["-Crelocation-model=pic"]),
            ("tree", ["-Clto=thin", "-Cllvm-args=-inline-cold-callsite-threshold=45",
                      "--cfg", 'feature="timeout-tree"'])]:
        subprocess.run(FLAGS+LIB[:-3]+dep+options+["-o", name+".o", "cleanup.rs"],
                       cwd=temp, check=True)
        objects[name] = Object((temp / (name+".o")).read_bytes())
    subprocess.run(FLAGS[:4]+["--crate-name", "cleanup", "-Copt-level=3", "-Coverflow-checks=yes",
                              "-Ccodegen-units=16", "--crate-type=cdylib", "-Clto=thin",
                              "-Csave-temps", "--emit=link"]+dep+["cleanup.rs"], cwd=temp, check=True)
    units = [Object(f.read_bytes()) for f in sorted(temp.glob("cleanup.cleanup.*.o"))]
    for name, token, size in [("main", "..Block$", 44), ("arc", "drop_slow", 160)]:
        objects[name], = [o for o in units if any(k == 2 and token in sym and n == size
                                                  for sym, k, _, _, n in o.syms)]
    return objects


def select(obj, unit, token, size):
    if unit not in ("writer", "queue", "borrowed"):
        return obj.function(token, size)
    _, wrapper = obj.function(token, 5)
    (off, typ, add, name, idx, val), = obj.relocs(wrapper)
    check((off, typ, add, val) == (1, 4, -4, 0) and obj.body(wrapper) == b"\xe9"+bytes(4),
          "timestamp specialization")
    check(("..Civil$" if unit == "writer" else "VecDeque") in name, "wrong encode call")
    symbol, section = obj.function(name.removeprefix(".text."), size)
    check(idx == section, "wrapper target")
    return symbol, section


def destination(role, target):
    if role == "add_site":
        return 0x64b0ef0, ".data.rel.ro", 24, 2, 0x64b0ef0
    if role in BODIES:
        addr, _, token, _ = BODIES[role]
        return addr, token, None, 4, addr
    if role in INDIRECT:
        slot, addr, token, length = INDIRECT[role]
        check(target.relative[slot] == addr, role+" GOT")
        return slot, token, length, 9, addr
    addr, token, length = EXTRA[role]
    return addr, token, length, 4, addr


def prefix(obj, idx, target, name, start):
    addr, size = TABLES[name]
    wanted = struct.pack("<3Q", 0, size, 8)
    choices = []
    for i, section in enumerate(obj.names):
        if not section.startswith(".data.rel.ro") or obj.body(i) != wanted:
            continue
        (offset, typ, add, _, sid, val), = obj.relocs(i)
        if (offset, typ, add, sid, val) == (0, 1, 0, idx, 0):
            choices.append(i)
    i, = choices
    raw = target.read(".data.rel.ro", addr, 24)
    check(raw == wanted and target.relative[addr] == start, name+" vtable")
    return dict(address=addr, section=obj.names[i], source_hex=obj.body(i).hex(),
                target_hex=raw.hex(), source_rela=[0, 1, 0], target_rela=[addr, 8, start])


def incoming(target, row, prior, ops, label):
    start = row["start"]
    if start not in prior:
        return
    old = prior[start]
    check(old["comparison"] == "unmapped" and old["sha256"] == row["target_body_sha256"],
          "prior direct reference")
    pc = int(old["caller_pcs"], 16)
    caller = ops[pc]
    base = int(caller["start"], 16)
    ins, = [i for i in MD.disasm(target.body(base), base) if i.address == pc]
    addr = TABLES[label][0] if label in TABLES else start
    if label in TABLES:
        check(ins.mnemonic == "lea" and ins.operands[-1].mem.base == X86_REG_RIP
              and ins.address+ins.size+ins.disp == addr, "vtable caller")
    else:
        check(ins.mnemonic == "call" and ins.operands[0].type == X86_OP_IMM
              and ins.operands[0].imm == start, "writer caller")
    check(ins.bytes.hex() == caller["target_instruction"] and int(caller["destination"], 16) == addr,
          "original operand")
    row["caller"] = dict(start=base, pc=pc, instruction=ins.bytes.hex(), destination=addr)


def bind(obj, idx, target, start, roles):
    raw = obj.body(idx)
    sites, rel = [], []
    insns = list(MD.disasm(raw, start))
    check(sum(i.size for i in insns) == len(raw), "incomplete function")
    for link, role in zip(obj.relocs(idx), roles.split(), strict=True):
        off, typ, add, sym, section, value = link
        addr, token, length, expected, resolved = destination(role, target)
        check(token in sym and typ == expected and value == 0 and add == -4
              and raw[off:off+4] == bytes(4), (role, link))
        local = obj.h[section][5] if section else 0
        check(length is None or length == local, (role, "source size"))
        ins, = [i for i in insns if i.address+i.size == start+off+4]
        if typ == 4:
            check(ins.mnemonic in ("jmp", "call") and ins.operands[0].type == X86_OP_IMM
                  and ins.imm_size == 4, "direct edge")
        else:
            check(ins.mnemonic in ("mov", "jmp", "call", "lea") and ins.operands[-1].type == X86_OP_MEM
                  and ins.operands[-1].mem.base == X86_REG_RIP and ins.disp_size == 4, "slot")
        site = dict(role=role, symbol=sym, local_extent=local, destination=addr, pc=ins.address,
                    mnemonic=ins.mnemonic, resolved=resolved)
        if role == "add_site":
            site["location"] = location(obj, section, target, role)
        elif role == "unwind":
            entry = describe(target, imports(target), addr)
            check(entry[1:5] == (".plt", "0x64ee178", "7", "6/_Unwind_Resume"), "unwind PLT")
            site["import_entry"] = list(entry)
        else:
            code = target.body(resolved)
            site.update(callee_sha256=sha(code), callee_extent=len(code))
        sites.append(site)
        rel.append(dict(offset=off, type=typ, addend=add, width=4))
    return sites, rel


def fixed_code(start, src, sites, rel):
    code = bytearray(src)
    for site, r in zip(sites, rel, strict=True):
        off = r["offset"]
        struct.pack_into("<i", code, off, site["destination"]+r["addend"]-(start+off))
    return bytes(code)


def compare_all(objects, target, prior):
    ops = {int(r["pc"], 16): r for r in table("operands.tsv")}
    records, blobs, offsets = [], bytearray(), {}
    for name, (start, unit, token, roles) in BODIES.items():
        obj = objects[unit]
        dst = target.body(start)
        symbol, idx = select(obj, unit, token, len(dst))
        src = obj.body(idx)
        sites, rel = bind(obj, idx, target, start, roles)
        result = compare(src, dst, rel)
        check(result["relocation_qualified"] and fixed_code(start, src, sites, rel) == dst, name)
        # The ordinary masked comparator must miss the displaced edge. The
        # additional fixed-layout check must catch every such mutation.
        for r in rel:
            bad = bytearray(dst)
            bad[r["offset"]] ^= 1
            check(compare(src, bad, rel)["relocation_qualified"] and
                  fixed_code(start, src, sites, rel) != bad, "displacement control")
        check(not compare(bytes([src[0]^1])+src[1:], dst, rel)["relocation_qualified"], "opcode")
        digest = sha(src)
        if digest not in offsets:
            offsets[digest] = len(blobs)
            blobs.extend(src)
        row = dict(name=name, start=start, end=start+len(dst), source_symbol=symbol, build=unit,
                   source_offset=offsets[digest], source_body_sha256=digest,
                   target_body_sha256=sha(dst), comparison=result, relocations=rel, sites=sites)
        if name in TABLES:
            row["vtable"] = prefix(obj, idx, target, name, start)
            va = TABLES[name][0]
            target.relative[va] ^= 1
            try:
                prefix(obj, idx, target, name, start)
            except ValueError as error:
                check(str(error) == name+" vtable", "control failure")
            else:
                raise ValueError("accepted retargeted vtable")
            finally:
                target.relative[va] ^= 1
        incoming(target, row, prior, ops, name)
        records.append(row)
    check(sum("caller" in r for r in records) == 13, "incoming caller count")
    for role, (slot, *_) in INDIRECT.items():
        target.relative[slot] ^= 1
        try:
            destination(role, target)
        except ValueError as error:
            check(str(error) == role+" GOT", role)
        else:
            raise ValueError("accepted retargeted GOT")
        finally:
            target.relative[slot] ^= 1
    return dict(target_sha256=SHA, records=records), bytes(blobs)


def timeout_queues(objects, target, prior):
    """Retain every failed whole-function comparison, with no partial masks."""
    out = []
    ops = {int(r["pc"], 16): r for r in table("operands.tsv")}
    for name, unit, start, size in [
            ("tc_buffer", "queue", 0x58263c0, 525),
            ("tc_count", "queue", 0x58267a0, 489),
            ("tc_borrow", "borrowed", 0x5827c90, 476)]:
        obj = objects[unit]
        symbol, idx = select(obj, unit, name, size)
        src = obj.body(idx)
        dst = target.body(start)
        links = list(obj.relocs(idx))
        rel = [dict(offset=off, type=typ, width=4, addend=add) for off, typ, add, *_ in links]
        result = compare(src, dst, rel) if len(src) == len(dst) else None
        check(result is None or not result["relocation_qualified"], name+" merits review")
        row = dict(name=name, start=start, end=start+len(dst), source_symbol=symbol,
                   target_body_sha256=sha(dst), source_hex=src.hex(), source_body_sha256=sha(src),
                   source_length=len(src), relocations=rel, source_symbols=[q[3] for q in links],
                   comparison=result, status="extent-mismatch" if result is None else "different")
        incoming(target, row, prior, ops, name)
        out.append(row)
        print(name, "source", len(src), "target", len(dst), "non-RELA differences",
              len(result["non_relocation_difference_offsets"]) if result else "unequal extents")
    return dict(target_sha256=SHA, records=out)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--cargo-target", type=Path, default=ROOT / "work/re008-depth/linked-cleanup")
    args = parser.parse_args()
    target = Target()
    (ROOT / "work").mkdir(exist_ok=True)
    prior = {int(r["start"], 16): r for r in csv.DictReader(
        (PRIOR / "inventory.tsv").read_text().splitlines(), delimiter="\t")}
    check(len(prior) == 300 and sum(int(r["length"]) for r in prior.values()) == 121063, "inventory")
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as temp:
        objects = build(Path(temp), args.cargo_target.resolve())
        doc, blobs = compare_all(objects, target, prior)
        pending = timeout_queues(objects, target, prior)
    rows = doc["records"]
    for file, data in [("records.json", (json.dumps(doc, indent=2)+"\n").encode()),
                       ("pending.json", (json.dumps(pending, indent=2)+"\n").encode()),
                       ("bodies.bin", blobs)]:
        path = THIS / file
        if args.write and not path.exists():
            path.write_bytes(data)
        check(path.read_bytes() == data, file)
    print("node #115", SHA)
    for r in rows:
        print(f'{r["start"]:#x} {r["name"]:12} raw {r["comparison"]["raw_equal_bytes"]}/'
              f'{r["end"]-r["start"]} RELA {len(r["relocations"])} full layout equal')
    print(len(rows), "FDEs,", sum(r["end"]-r["start"] for r in rows), "bytes,",
          sum(len(r["sites"]) for r in rows), "operands,", len(TABLES), "vtable prefixes")
    covered = {a for a, r in prior.items() if r["comparison"] not in ("unmapped", "extent-mismatch")}
    covered.update(r["start"] for r in rows if r["start"] in prior)
    print("Direct comparisons", len(covered), "/ 300,", sum(int(prior[a]["length"]) for a in covered),
          "/ 121063 bytes")
    print("Rejected text, displacement, vtable and GOT controls")


if __name__ == "__main__":
    main()
