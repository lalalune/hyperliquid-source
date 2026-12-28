#!/usr/bin/env python3
"""RE-008. Reconstruct three signed-state JSON paths on the Linux #115 image."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent / "RE-008-node115-consensus-signature-limbs"
sys.path.insert(0, str(HERE.parent / "RE-008-node115-consensus-array-fields"))
from replay_arrays import (ROOT, SHA, MD, Object, Target, check, check_operand, compare, sha,
                           imports, incoming, table, prior_results, registered, load_registry,
                           PATH, LITERAL, SERDE, PREFIX, SLOTS)
from replay import build
from hex_replay import VERSION, ARCHIVE, compile_hex
import verify_integer


def compile_fields(dest, archive, itoa):
    numbers = build(dest)
    compile_hex(dest, archive)
    check(sha(itoa.read_bytes()) == verify_integer.ARCHIVE, "itoa archive")
    decimal = verify_integer.build(itoa, dest)
    # Keep the original dependency intact. Only the inlining of the cold
    # invalid-raw-value constructor changes in this comparison build.
    copy = dest / "serde_json"
    shutil.copytree(SERDE / "src", copy / "src")
    src = copy / "src/ser.rs"
    check(sha(src.read_bytes()) == "f2b8cc0b97e30c49dbc58698fa22c14a7d56ea616cdb57b067835a59af49a75f",
          "serde_json source")
    name = "fn invalid_raw_value()"
    check(src.read_text(encoding="utf-8").count(name) == 1, "inlining site")
    src.write_text(src.read_text(encoding="utf-8").replace(name, "#[inline(always)] "+name), encoding="utf-8")
    deps = dest / "release/deps"
    common = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
              "-Crelocation-model=pie", f"-Ldependency={deps}", f"-Ldependency={dest}"]
    def lib(name):
        path, = deps.glob("lib"+name+"-*.rlib")
        return f"--extern={name}={path}"
    flags = [lib(n) for n in ("memchr", "itoa", "zmij", "serde_core")]
    flags += ['--cfg=feature="'+f+'"' for f in ("std", "raw_value", "unbounded_depth")]
    sub = dest/"libserde_json.rlib"
    subprocess.run(common+flags+['--cfg=fast_arithmetic="64"', "--crate-type=rlib",
                   "--crate-name=serde_json", f"--remap-path-prefix={copy}={PATH}",
                   copy/"src/lib.rs", "-o", sub], check=True)
    args = common+[lib("serde"), f"--extern=serde_json={sub}",
                   f"--extern=impl_serde={dest}/libimpl_serde.rlib"]
    out = dest/"libbundle.rlib"
    subprocess.run(args+["--crate-type=rlib", "--crate-name=bundle", "-Ccodegen-units=16",
                         "-Cllvm-args=-inlinehint-threshold=300", HERE/"bundle.rs",
                         "-o", out], check=True)
    subprocess.run(args+["--test", f"--extern=bundle={out}", HERE/"cases.rs",
                         "-o", dest/"bundle_cases"], check=True)
    subprocess.run([dest/"bundle_cases", "--test-threads=1"], check=True)
    objects = {"numbers": numbers, "decimal": decimal}
    for member in subprocess.check_output(["ar", "t", out], text=True).splitlines():
        if member.endswith(".o"):
            objects[member] = Object(subprocess.check_output(["ar", "p", out, member]))
    return objects


# The order reflects the incoming calls. The last three addresses have
# earlier registry owners and the final float comparison is a negative.
FIELDS = {
    0x5075db0: ("signed_action_bundles", "15serialize_entry", 1215),
    0x5090810: ("signed_actions", "15serialize_entry", 654),
    0x506d150: ("broadcaster", "15serialize_entry", 418),
    0x5079ee0: ("broadcaster_nonce", "compact_number", 486),
    0x4dfe400: ("nonce decimal", "u64$GT$5write", 322),
    0x2ec7bd0: ("votes", "15serialize_entry", 1642),
    0x2ede1b0: ("vote address hex", "13serialize_raw", 260),
    0x282d550: ("adu", "9field_adu", 193),
    0x53caf10: ("bundle", "Payload", 326),
    0x2ec30e0: ("action", "15serialize_entry", 384),
    0x2ebc090: ("quorumReached", "15serialize_entry", 535),
    0x2762880: ("adu float", "Float", 230),
}
DIRECT = {0x5075db0, 0x2ec7bd0, 0x282d550}
OLD = {0x53caf10, 0x2ec30e0, 0x2ebc090}
# format_escaped_str_contents, reserve, unreachable literal, Location.
BUNDLE = (0x50a3510, 0x5963a10, 0x91c251, 0x64a1ea0)
VOTE = (0x2ecabd0, 0x2ef3770, 0x640901, 0x6460c08)
FLOAT = (0x25bf330, 0x231e050, 0x5f2167, 0x6433bb0)
BRANCHES = {
    0x5075db0: ("Payload", 0x53caf10),
    0x5090810: ("..Tx$", 0x5923350),
    0x2ec30e0: ("..Tx$", 0x2ee2f60),
    0x282d550: ("Float", 0x2762880),
}
GOT = {**SLOTS, "unwrap_failed": (0x64df830, 0x1680c10),
       "to_hex_raw": (0x64e4d08, 0x2eabb50), "Error6syntax": (0x64e0b08, 0x5c54800),
       "write_to_zmij_buffer": (0x64e13d0, 0x5d0e4c0)}
TEXT = {b"signed_actions": 0x9251f0, b"broadcaster": 0x9251fe, b"broadcaster_nonce": 0x925209,
        b"adu": 0x5f6b4a, b"0x": 0x641fec, b"".join(f"{i:02d}".encode() for i in range(100)): 0x91721d}
NAV = "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs"


def data(owner, section, target, group):
    raw = owner.body(section)
    if len(raw) != 24:
        addr = group[2] if raw == LITERAL else TEXT[raw]
        check(target.read(".rodata", addr, len(raw)) == raw, "literal pool")
        return addr, dict(literal=raw.decode())
    zero, length, line, col = struct.unpack("<QQII", raw)
    dest, pointer, text = {
        (641, 42): (group[3], 0x449ad3, PATH+"/src/ser.rs"),
        (664, 42): (0x6433bb0, 0x449ad3, PATH+"/src/ser.rs"),
        (224, 1): (0x649cc78, 0x43eb44, PREFIX+"/src/lib.rs"),
        (534, 47): (0x6461708, 0x43a956, NAV),
        (161, 36): (0x6461658, 0x43a956, NAV),
    }[line, col]
    (off, typ, add, _, sid, value), = owner.relocs(section)
    check(not zero and length == len(text) and (off, typ) == (0, 1) and
          owner.body(sid)[add+value:add+value+length] == text.encode(), "source pointer")
    check(target.relative[dest] == pointer and target.read(".rodata", pointer, length) == text.encode(),
          "path pointer")
    check(raw == target.read(".data.rel.ro", dest, 24), "Location record")
    return dest, dict(path=text, line=line, column=col, relative=pointer,
                      source_pointer_addend=add+value, raw_hex=raw.hex())


def prior_body(entry, target):
    ref = entry["source"]
    start, end, offset = entry["start"], entry["end"], ref["offset"]
    record = entry["source_record"]
    raw = (ROOT/ref["path"]).read_bytes()[offset:offset+end-start]
    check(sha(raw) == ref["body_sha256"] == record["source_body_sha256"]
          and end == target.ends[start] == record["end"] and start == record["start"]
          and sha(target.body(start)) == entry["target_body_sha256"]
          and compare(raw, target.body(start), record["relocations"])["relocation_qualified"],
          "prior registry owner")
    return raw


def bind(start, obj, idx, target, registry, symbols, dynamic):
    group = FLOAT if start in (0x282d550, 0x2762880) else VOTE if start < 0x3000000 else BUNDLE
    src, dst = obj.body(idx), target.body(start)
    inst = {i.address+i.size: i for i in MD.disasm(dst, start)}
    fields, sites = [], []
    linked = bytearray(src)
    for off, typ, add, name, sid, val in obj.relocs(idx):
        check(not val and add == -4 and src[off:off+4] == bytes(4), "object RELA")
        ins = inst[start+off+4]
        if typ == 2:
            owner, section = (obj, sid) if sid else symbols[name]
            addr, detail = data(owner, section, target, group)
            role = "location" if "path" in detail else "literal"
            if role == "location":
                target.relative[addr] += 1
                try:
                    data(owner, section, target, group)
                except ValueError as error:
                    check(str(error) == "path pointer", "wrong pointer control")
                else:
                    raise ValueError("changed path pointer accepted")
                finally:
                    target.relative[addr] -= 1
        elif typ == 9 and name == "memcpy":
            role, addr = name, 0x64df508
            check(dynamic[addr] == (6, 7, name), "memcpy import")
            detail = dict(dynamic=list(dynamic[addr]))
        elif typ == 9:
            role, = [token for token in GOT if token in name]
            addr, callee = GOT[role]
            check(target.relative[addr] == callee, "GOT slot")
            detail = dict(relative=callee, callee_sha256=sha(target.body(callee)))
            if callee in registry:
                detail.update(registered(registry, target, callee, role))
        else:
            check(typ == 4, "PLT32")
            local, section = (obj, sid) if sid else symbols[name]
            code = local.body(section)
            if "15serialize_entry" in name:
                check(start == 0x53caf10, "bundle field reference")
                role, addr = "15serialize_entry", {654: 0x5090810, 418: 0x506d150,
                                                   492: 0x5079ee0}[len(code)]
            elif "9serialize17h" in name:
                role, addr = BRANCHES[start]
                check(role in name, "field value serializer")
            else:
                callees = {"format_escaped_str_contents": group[0], "do_reserve_and_handle": group[1],
                           "serialize_raw": 0x2ede1b0 if group == VOTE else 0x4e1c250,
                           "13serialize_key": 0x26077c0, "5write": 0x4dfe400}
                role, = [token for token in callees if token in name]
                addr = callees[role]
            detail = dict(local_length=len(code), local_sha256=sha(code),
                          callee_sha256=sha(target.body(addr)))
            if addr in registry:
                detail.update(registered(registry, target, addr, role if addr != 0x53caf10 else "9serialize"))
            if addr in (0x5923350, 0x2ee2f60):
                detail["payload_status"] = "opaque"
        if ins.mnemonic == "jmp":
            check(typ == 4 and start == 0x2ec30e0 and ins.imm_size == 4
                  and ins.imm_offset == start+off-ins.address and ins.operands[0].imm == addr,
                  "action tail call")
        else:
            check_operand(ins, typ, start+off-ins.address, addr)
        fields.append(dict(offset=off, type=typ, width=4, addend=add))
        sites.append(dict(pc=ins.address, destination=addr, role=role, symbol=name, **detail))
        struct.pack_into("<i", linked, off, addr+add-start-off)
    result = compare(src, dst, fields)
    if start in (0x53caf10, 0x2762880):
        check(len(result["non_relocation_difference_offsets"]) == (4 if start == 0x53caf10 else 12),
              "negative comparison")
    else:
        check(result["relocation_qualified"] and linked == dst, f"function {start:#x}")
    check(not compare(bytes([src[0]^1])+src[1:], dst, fields)["relocation_qualified"], "opcode")
    for field in fields:
        wrong = bytearray(dst)
        wrong[field["offset"]] ^= 1
        check(compare(bytes(wrong), dst, fields)["relocation_qualified"] and wrong != dst, "RELA")
    return dict(relocations=fields, sites=sites, comparison=result, fixed_layout_sha256=sha(linked))


def verify(objects):
    target = Target()
    inv, _ = prior_results(target)
    prev = (PRIOR / "records.json").read_bytes()
    check(sha(prev) == "6a8f527d6dc6dff59309d74acfa505fac9c4c39308c27d6a8c402e763085001c",
          "previous direct scope")
    missing = set(json.loads(prev)["coverage"]["missing"])
    check(len(missing) == 28 and DIRECT <= missing, "prior scope")
    dynamic = imports(target)
    ops = {int(r["pc"], 16): r for r in table("operands.tsv")}
    registry = load_registry(OLD | {0x2eabb50, 0x26077c0, 0x4e1c250, 0x5c54800, 0x5d0e4c0,
                                   *BUNDLE[:2], *VOTE[:2], *FLOAT[:2]})
    symbols = {}
    for member, obj in objects.items():
        if member in ("numbers", "decimal"):
            continue
        for name, kind, idx, value, size in obj.syms:
            if kind in (1, 2) and name and size and idx and not value and len(obj.body(idx)) == size:
                symbols[name] = (obj, idx)
    records, overlap, negatives, binary = [], [], [], bytearray()
    all_rows = {}
    for start, (label, token, length) in FIELDS.items():
        source = {0x5079ee0: "numbers", 0x4dfe400: "decimal"}.get(start)
        member, = [unit for unit, obj in objects.items()
                   if (unit == source if source else unit not in ("numbers", "decimal"))
                   and any(kind == 2 and token in name and size == length
                           for name, kind, _, _, size in obj.syms)]
        obj = objects[member]
        name, idx = obj.function(token, length)
        src = obj.body(idx)
        check(len(src) == len(target.body(start)), "FDE and STT_FUNC")
        bound = bind(start, obj, idx, target, registry, symbols, dynamic)
        row = dict(name=label, start=start, end=target.ends[start], member=member, source_symbol=name,
                   source_body_sha256=sha(src), target_body_sha256=sha(target.body(start)),
                   callers=incoming(target, start, inv, ops) if start in DIRECT else [], **bound)
        all_rows[start] = row
        if start in OLD:
            entry = registry[start]
            raw = prior_body(entry, target)
            old = entry["source_record"]["relocations"]
            check([(r["offset"], r.get("type", r.get("kind")), r["addend"]) for r in old] ==
                  [(r["offset"], r["type"], r["addend"]) for r in row["relocations"]],
                  "prior operands")
            linked = bytearray(raw)
            for site, field in zip(row["sites"], row["relocations"], strict=True):
                off = field["offset"]
                struct.pack_into("<i", linked, off, site["destination"]-start-off-4)
            check(linked == target.body(start), "registered source at target layout")
            row.update(owner=entry["id"], owner_source_sha256=sha(raw),
                       owner_fixed_layout_sha256=sha(linked), source_hex=src.hex())
            overlap.append(row)
        elif start == 0x2762880:
            row["source_hex"] = src.hex()
            negatives.append(row)
        else:
            row["source_offset"] = len(binary)
            binary.extend(src)
            records.append(row)
    for start, row in all_rows.items():
        for site in row["sites"]:
            callee = site["destination"]
            if callee in all_rows:
                next_row = all_rows[callee]
                if callee == 0x5079ee0:
                    check(site["local_length"] == 492 and next_row["end"]-callee == 486,
                          "nonce specialization")
                else:
                    check(site["local_sha256"] == next_row["source_body_sha256"], "nested body")
                next_row["callers"].append(dict(caller=start, pc=site["pc"]))
    for pc, addr in ((0x2ed64ad, 0x2ec30e0), (0x2ed6502, 0x2ebc090)):
        call = ops[pc]
        check(int(call["destination"], 16) == addr and
              target.read(".text", pc, 5).hex() == call["target_instruction"], "sibling call")
        all_rows[addr]["callers"].append(dict(caller=0x2ed6430, pc=pc))
    check(all(r["callers"] for r in all_rows.values()), "disconnected comparison")
    missing -= DIRECT
    coverage = dict(total=len(inv), matched=len(inv)-len(missing), missing=sorted(missing),
                    total_bytes=sum(int(r["length"]) for r in inv.values()),
                    matched_bytes=sum(int(r["length"]) for a, r in inv.items() if a not in missing))
    return dict(target_sha256=SHA, impl_serde_sha256=ARCHIVE, itoa_sha256=verify_integer.ARCHIVE,
                records=records, rechecked=overlap, negatives=negatives, coverage=coverage), bytes(binary)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--impl-serde", type=Path)
    parser.add_argument("--itoa", type=Path)
    args = parser.parse_args()
    cache = Path.home()/".cargo/registry/cache"
    archive = args.impl_serde or next(cache.glob(f"*/{VERSION}.crate"))
    integer = args.itoa or next(cache.glob(f"*/{verify_integer.CRATE}.crate"))
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as temp:
        result, binary = verify(compile_fields(Path(temp), archive, integer))
    for filename, raw in (("records.json", (json.dumps(result, indent=2)+"\n").encode()),
                          ("bodies.bin", binary)):
        path = HERE/filename
        if args.write:
            path.write_bytes(raw)
        check(path.read_bytes() == raw, filename)
        print(filename, sha(raw))
    print("RE-008", SHA)
    for key in ("records", "rechecked", "negatives"):
        for row in result[key]:
            c = row["comparison"]
            print(key, hex(row["start"]), row["name"], "raw", c["raw_equal_bytes"], "/",
                  c["bytes"], "RELAs", len(row["relocations"]), "outside differences",
                  c["non_relocation_difference_offsets"])
    print("PASS registered source layouts, call, pointer, opcode and displacement controls")
    print({k: v for k, v in result["coverage"].items() if k != "missing"})


if __name__ == "__main__":
    main()
