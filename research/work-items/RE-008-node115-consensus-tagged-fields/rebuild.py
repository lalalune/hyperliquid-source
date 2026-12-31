#!/usr/bin/env python3
"""RE-008. Rebuild the N and Q outer serializers and their relocation bindings."""
import argparse
import json
import re
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

THIS = Path(__file__).resolve().parent
PRIOR = THIS.parent / "RE-008-node115-consensus-number-fields"
sys.path.insert(0, str(PRIOR))
from hex_replay import VERSION, compile_hex
from replay import (ROOT, SHA, MD, Object, Target, X86_OP_IMM, check, sha, build, PATH, table,
                    load_registry, registered, incoming, imports, compare, prior_results)
from verify import X86_OP_MEM, X86_REG_RIP

# N, Q, escaping, reserve, addition and subtraction Location records.
GROUPS = [
    (0x5ff063, 0x5ff065, 0x25bf330, 0x231e050, 0x6440c20, 0x6440bf0),
    (0x79cfe4, 0x79cfe3, 0x46708b0, 0x43bd910, 0x646a190, 0x646a160),
    (0x9249fb, 0x9249fd, 0x50a3510, 0x5963a10, 0x64a8078, 0x64a8048),
]
# Copy group, source specialization, observed inner call (zero for unit).
CASES = {
    0x28992c0: (0, "niche", 0x28f20d0),
    0x28996c0: (0, "data", 0x2922440),
    0x2899ab0: (0, "digest", 0x2630fd0),
    0x2899ed0: (0, "data", 0x2920320),
    0x289a2c0: (0, "unit", 0),
    0x289a6c0: (0, "digest", 0x2630fd0),
    0x3676c40: (1, "digest", 0x3ee7590),
    0x3677060: (1, "data", 0x44d3d10),
    0x3677450: (1, "data", 0x44d5f70),
    0x3677840: (1, "niche", 0x46b9320),
    0x3677c40: (1, "unit", 0),
    0x5364a00: (2, "data", 0x5afebd0),
    0x5364df0: (2, "data", 0x5afcc70),
    0x53651e0: (2, "niche", 0x53bda70),
    0x53655e0: (2, "digest", 0x4e1c140),
    0x5365a00: (2, "unit", 0),
}
OVERFLOW = {"add": (0x64df520, 0x1681da0, 2022), "sub": (0x64df848, 0x1681e40, 2032)}


def compile_tags(dest, archive):
    # Reuse the locked, offline dependency build and fixed-width comparison.
    build(dest)
    compile_hex(dest, archive)
    deps = dest / "release/deps"
    args = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
            "-Crelocation-model=pie", f"-Ldependency={deps}", f"-Ldependency={dest}"]
    for name in ("serde", "serde_json"):
        lib, = deps.glob(f"lib{name}-*.rlib")
        args += ["--extern", f"{name}={lib}"]
    args += ["--extern", "impl_serde="+str(dest/"libimpl_serde.rlib")]
    subprocess.run(args+["--crate-name=tags", "--crate-type=rlib", "-Ccodegen-units=16",
                         "-Cllvm-args=-inlinehint-threshold=400", "--out-dir", dest,
                         THIS/"tags.rs"], check=True)
    lib = dest/"libtags.rlib"
    subprocess.run(args+["--test", "--extern", f"tags={lib}", THIS/"cases.rs",
                         "-o", dest/"cases_tags"], check=True)
    subprocess.run([dest/"cases_tags", "--test-threads=1"], check=True)
    funcs = {}
    for member in subprocess.check_output(["ar", "t", lib], text=True).splitlines():
        if not member.endswith(".o"):
            continue
        obj = Object(subprocess.check_output(["ar", "p", lib, member]))
        for name, kind, idx, val, size in obj.syms:
            if kind == 2 and not val and size and obj.names[idx].startswith(".text."):
                check(size == len(obj.body(idx)), "function extent")
                funcs[name] = (obj, idx, member)
    return funcs


def location(target, va, obj, idx, line):
    path = (PATH+"/src/ser.rs").encode()
    (off, kind, add, _, text, val), = obj.relocs(idx)
    check((off, kind) == (0, 1) and obj.body(text)[add+val:add+val+len(path)] == path,
          "object source name")
    check(target.relative[va] == 0x449ad3 and target.read(".rodata", 0x449ad3, len(path)) == path,
          "source path RELATIVE")
    check(target.read(".data.rel.ro", va, 24) == obj.body(idx) ==
          struct.pack("<QQII", 0, len(path), line, 9), "source record")
    return dict(path=path.decode(), pointer=target.relative[va], source_addend=add+val,
                line=line, column=9, raw_hex=obj.body(idx).hex())


def roles(group, form, payload):
    n, q, escape, reserve, add, sub = GROUPS[group]
    result = [("N", n), ("escape", escape), ("memcpy", 0x64df508), ("reserve", reserve),
              ("Q", q), ("escape", escape)]
    if payload:
        result.append((form, payload))
    result.append(("memcpy", 0x64df508))
    result += [("reserve", reserve)] * (11 if form == "unit" else 10)
    result += [("location_add", add), ("overflow_add", OVERFLOW["add"][0])]
    if form != "unit":
        result += [("location_sub", sub), ("overflow_sub", OVERFLOW["sub"][0])]
    return result


def check_operand(ins, kind, offset, dest):
    if kind == 4:
        check(ins.mnemonic == "call" and ins.imm_offset == offset and ins.imm_size == 4
              and ins.operands[0].type == X86_OP_IMM and ins.operands[0].imm == dest,
              "direct call")
    else:
        check(ins.mnemonic in ("call", "mov", "lea") and ins.disp_offset == offset
              and ins.disp_size == 4 and ins.operands[-1].type == X86_OP_MEM
              and ins.operands[-1].mem.base == X86_REG_RIP
              and ins.address+ins.size+ins.disp == dest, "RIP-relative operand")


def bind(target, registry, dynamic, funcs, start, obj, section, group, form, payload, hex_rows):
    src, dst = obj.body(section), target.body(start)
    decoded = {i.address+i.size: i for i in MD.disasm(dst, start)}
    links = list(obj.relocs(section))
    linked = bytearray(src)
    sites, rel = [], []
    for (role, va), (off, kind, add, sym, sid, value) in zip(
            roles(group, form, payload), links, strict=True):
        check(value == 0 and add == -4 and src[off:off+4] == bytes(4), "RELA field")
        ins = decoded[start+off+4]
        check_operand(ins, kind, start+off-ins.address, va)
        details = {}
        if role in ("Q", "N"):
            check(kind == 2 and obj.body(sid) == role.encode() ==
                  target.read(".rodata", va, 1), "variant literal")
        elif role.startswith("location_"):
            check(kind == 2, "Location kind")
            details = location(target, va, obj, sid, OVERFLOW[role[-3:]][2])
        elif role.startswith("overflow_"):
            op = role[-3:]
            check(kind == 9 and sym.endswith("panic_const_"+op+"_overflow") and
                  target.relative[va] == OVERFLOW[op][1], "overflow slot")
            details = dict(relative=target.relative[va], callee_sha256=sha(target.body(target.relative[va])))
        elif role == "memcpy":
            check(kind == 9 and sym == "memcpy" and dynamic[va] == (6, 7, sym), "memcpy slot")
            details["dynamic"] = list(dynamic[va])
        else:
            token = {"escape": "format_escaped_str_contents", "reserve": "do_reserve_and_handle",
                     "digest": "serialize_raw", "niche": "Embedded", "data": "Aligned"}[role]
            check(kind == 4 and token in sym and va in target.ends, "callee role")
            owner, idx, _ = funcs[sym]
            local = owner.body(idx)
            if role in ("escape", "reserve", "digest"):
                details = registered(registry, target, va, token)
            else:
                details = dict(callee_sha256=sha(target.body(va)), payload_status="opaque")
            if role == "digest":
                row = hex_rows[va]
                check(sha(local) == row["source_body_sha256"] and
                      [start, ins.address] in [[r["caller"], r["pc"]] for r in row["callers"]],
                      "hex call binding")
            details.update(local_sha256=sha(local), local_length=len(local),
                           target_length=len(target.body(va)))
        sites.append(dict(pc=ins.address, destination=va, role=role, symbol=sym, **details))
        rel.append(dict(offset=off, type=kind, addend=add, width=4))
        struct.pack_into("<i", linked, off, va+add-(start+off))
    result = compare(src, dst, rel)
    check(result["relocation_qualified"] and linked == dst, "whole FDE at fixed layout")
    # No field can silently point one byte away from its recorded destination.
    for r in rel:
        wrong = bytearray(linked)
        wrong[r["offset"]] ^= 1
        check(compare(wrong, dst, rel)["relocation_qualified"] and wrong != dst, "relocation control")
    tag, = [i for i in decoded.values() if i.mnemonic == "cmp" and i.address-start < 24]
    check(tag.operands[0].size == (4 if form in ("niche", "data") else 1) and
          tag.operands[1].imm == (134 if form == "niche" else 1), "discriminant")
    wrong = bytearray(src)
    wrong[tag.address-start+tag.imm_offset] ^= 1
    check(not compare(wrong, dst, rel)["relocation_qualified"], "tag mutation")
    return dict(relocations=rel, sites=sites, comparison=result, linked_sha256=sha(linked))


def verify(funcs):
    target = Target()
    inv, _ = prior_results(target)
    previous = (PRIOR / "hex.json").read_bytes()
    check(sha(previous) == "a861298d0672ff42c855d7d04300a494277e99a9f2e1c29cca48e1b0550f88f9",
          "prior scope")
    prior = json.loads(previous)
    gap = set(prior["coverage"]["missing"])
    check(set(CASES) <= gap and len(gap) == 56, "selected references")
    hex_rows = {r["start"]: r for r in prior["records"]}
    addresses = {addr for group in GROUPS for addr in group[2:4]}
    registry = load_registry(addresses | {a for _, k, a in CASES.values() if k == "digest"})
    dynamic = imports(target)
    ops = {int(r["pc"], 16): r for r in table("operands.tsv")}
    records, buf, offsets = [], bytearray(), {}
    for start, (group, form, payload) in CASES.items():
        (symbol, (obj, idx, member)), = [(name, definition) for name, definition in funcs.items()
                                         if "choice_"+form in name]
        dst = target.body(start)
        check(obj.function("choice_"+form, len(dst)) == (symbol, idx), "function selection")
        src = obj.body(idx)
        if form not in offsets:
            offsets[form] = len(buf)
            buf.extend(src)
        pos = offsets[form]
        check(buf[pos:pos+len(src)] == src, "template")
        bound = bind(target, registry, dynamic, funcs, start, obj, idx, group, form, payload, hex_rows)
        records.append(dict(name=form, start=start, end=target.ends[start], source_symbol=symbol,
                            member=member, source_offset=pos, source_body_sha256=sha(src),
                            target_body_sha256=sha(dst), callers=incoming(target, start, inv, ops), **bound))
    for _, _, _, _, add, sub in GROUPS:
        for addr in (add, sub):
            record = next(s for row in records for s in row["sites"] if s["destination"] == addr)
            row = next(r for r in records if record in r["sites"])
            owner, idx, _ = funcs[row["source_symbol"]]
            sid, = [sid for _, _, _, sym, sid, _ in owner.relocs(idx) if sym == record["symbol"]]
            target.relative[addr] ^= 1
            try:
                location(target, addr, owner, sid, record["line"])
            except ValueError as exc:
                check(str(exc) == "source path RELATIVE", "path control")
            else:
                raise ValueError("corrupted path accepted")
            finally:
                target.relative[addr] ^= 1
    missing = gap-set(CASES)
    return dict(target_sha256=SHA, records=records,
                coverage=dict(total=len(inv), matched=len(inv)-len(missing), missing=sorted(missing),
                              total_bytes=sum(int(v["length"]) for v in inv.values()),
                              matched_bytes=sum(int(v["length"]) for a, v in inv.items()
                                                if a not in missing))), bytes(buf)


def comparable(report):
    # Every escape reference is resolved and its definition checked before
    # comparing the report. A different Cargo home changes this local suffix.
    pattern = rb'("symbol": "_ZN10serde_json3ser27format_escaped_str_contents17h[0-9a-f]{16}E)\.llvm\.([0-9]+)(")'
    check(len(set(re.findall(pattern, report))) == 1, "inconsistent local escape names")
    normalized, n = re.subn(pattern, rb'\1\3', report)
    check(n == 2*len(CASES), "escape reference count")
    return normalized


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--archive", type=Path)
    args = parser.parse_args()
    archive = args.archive or next((Path.home()/".cargo/registry/cache").glob(f"*/{VERSION}.crate"))
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as temp:
        doc, binary = verify(compile_tags(Path(temp), archive))
    for name, raw in [("records.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()),
                      ("bodies.bin", binary)]:
        path = THIS/name
        if args.write:
            path.write_bytes(raw)
        stored = path.read_bytes()
        if name == "records.json":
            check(comparable(stored) == comparable(raw), name)
            if stored != raw:
                print("Only local ThinLTO suffix differs, stored report", sha(stored))
        else:
            check(stored == raw, name)
        print(name, sha(raw))
    rows = doc["records"]
    print(SHA, len(rows), "FDEs", sum(len(r["callers"]) for r in rows), "incoming references",
          sum(len(r["sites"]) for r in rows), "RELA fields")
    print({key: sum(r["comparison"][key] for r in rows)
           for key in ("bytes", "raw_equal_bytes", "equal_non_relocation_bytes")})
    print("PASS tag, relocation and source pointer controls")
    print({k: v for k, v in doc["coverage"].items() if k != "missing"})


if __name__ == "__main__":
    main()
