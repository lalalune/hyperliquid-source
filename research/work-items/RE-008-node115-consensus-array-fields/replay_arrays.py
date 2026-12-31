#!/usr/bin/env python3
"""Whole-section comparisons for the RE-008 array and pair writers on #115."""
import argparse
from collections import Counter
import json
from pathlib import Path
import os
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
PREVIOUS = HERE.parent / "RE-008-node115-consensus-tagged-fields"
sys.path.insert(0, str(PREVIOUS))
from rebuild import (ROOT, SHA, MD, Object, Target, check, check_operand, compare, sha,
                     imports, incoming, table, prior_results, registered, load_registry)
from replay import PATH, LITERAL, SERDE, HERE as NUMBERS
from verify_integer import PREFIX

# Within each copy: serializer helpers, literal pools and Location records.
KEYS = (0x26077c0, 0x4713ba0, 0x510d230)
ESCAPE = (0x25bf330, 0x46708b0, 0x50a3510)
RESERVE = (0x231e050, 0x43bd910, 0x5963a10)
ELEMENT = (0x2609180, 0x4718590, 0x5113ca0)
DECIMAL = (0x25fba40, 0x46ef580)
PAYLOAD = (0x275e3b0, 0x4213e50)
DIGITS = (0x5f1383, 0x7d9d8e, 0x91b2fc)
PANIC = (0x5f2167, 0x7db8e6, 0x91c251)
LOCATIONS = {
    (510, 42): (0x6433be0, 0x6493b00, 0x64a1ee8),
    (524, 42): (0x6433bf8, 0x6493b18, 0x64a1f00),
    (641, 42): (0x6433b98, None, 0x64a1ea0),
    (664, 42): (0x6433bb0, 0x6493ad0, 0x64a1eb8),
    (1979, 9): (0x64338d0, 0x6493860, 0x64a1e58),
    (1989, 9): (0x6433900, 0x6493890, 0x64a1e88),
    (224, 1): (0x6433598, 0x64937a0),
}
SLOTS = {"5panic": (0x64df730, 0x1680e60),
         "panic_const_add_overflow": (0x64df520, 0x1681da0),
         "panic_const_sub_overflow": (0x64df848, 0x1681e40)}
SPECS = {
    "compact": ("SerializeMap15serialize_entry", 991, [(0x25b01e0, 0), (0x5080690, 2)]),
    "pretty": ("SerializeMap15serialize_entry", 1015, [(0x2598b40, 0), (0x46572f0, 1), (0x509e600, 2)]),
    "pairs": ("SerializeMap15serialize_entry", 1921, [(0x258e910, 0), (0x25b2340, 0),
                                                       (0x4653600, 1), (0x4657ab0, 1)]),
    "element": ("17serialize_element", 552, list(zip(ELEMENT, range(3)))),
    "decimal": ("Sealed$u20$for$u20$u64$GT$5write", 322, list(zip(DECIMAL, range(2)))),
    "display": ("field_display", 405, [(0x5076270, 2)]),
}
DIRECT = {"11collect_str": (None, None, 0x4fcd860),
          "13serialize_key": KEYS, "format_escaped_str_contents": ESCAPE,
          "do_reserve_and_handle": RESERVE, "17serialize_element": ELEMENT,
          "Sealed$u20$for$u20$u64$GT$5write": DECIMAL, "arrays..Item": PAYLOAD}


def compile_arrays(dest):
    cargo = ["cargo", "+1.95.0"]
    options = ["--locked", "--offline", "--manifest-path", NUMBERS/"Cargo.toml"]
    metadata = json.loads(subprocess.check_output(
        cargo+["metadata", "--format-version=1"]+options, cwd=ROOT))
    itoa, = [Path(p["manifest_path"]).parent for p in metadata["packages"]
             if p["name"] == "itoa" and p["version"] == "1.0.11"]
    flags = (f"-Crelocation-model=pie --remap-path-prefix={SERDE}={PATH} "
             f"--remap-path-prefix={itoa}={PREFIX}")
    env = dict(os.environ, CARGO_TARGET_DIR=str(dest), CARGO_BUILD_JOBS="2", RUSTFLAGS=flags)
    subprocess.run(cargo+["build", "--release", "--lib"]+options, cwd=ROOT, env=env, check=True)
    deps = dest / "release/deps"
    args = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
            "-Crelocation-model=pie", f"-Ldependency={deps}", f"-Ldependency={dest}"]
    for name in ("serde", "serde_json"):
        library, = deps.glob(f"lib{name}-*.rlib")
        args += ["--extern", f"{name}={library}"]
    subprocess.run(args+["--crate-type=rlib", "--crate-name=arrays", "-Ccodegen-units=16",
                         "-Cllvm-args=-inlinehint-threshold=300", "--out-dir", dest,
                         HERE/"arrays.rs"], check=True)
    archive = dest / "libarrays.rlib"
    subprocess.run(args+["--test", "--extern", f"arrays={archive}", HERE/"cases.rs",
                         "-o", dest/"cases_arrays"], check=True)
    subprocess.run([dest/"cases_arrays", "--test-threads=1"], check=True)
    defs = {}
    for member in subprocess.check_output(["ar", "t", archive], text=True).splitlines():
        if member.endswith(".o"):
            obj = Object(subprocess.check_output(["ar", "p", archive, member]))
            for name, kind, idx, value, length in obj.syms:
                if kind == 2 and length and obj.names[idx].startswith(".text."):
                    check(not value and len(obj.body(idx)) == length, "whole STT_FUNC")
                    defs[name] = (obj, idx, member)
    return defs


def data(obj, idx, target, group):
    raw = obj.body(idx)
    if len(raw) == 24:
        zero, length, line, column = struct.unpack("<QQII", raw)
        va = LOCATIONS[line, column][group]
        path, ptr = ((PREFIX+"/src/lib.rs", 0x43eb44) if line == 224
                     else (PATH+"/src/ser.rs", 0x449ad3))
        (off, typ, add, _, text, value), = obj.relocs(idx)
        check(not zero and length == len(path) and (off, typ) == (0, 1) and
              obj.body(text)[add+value:add+value+length] == path.encode(), "object path")
        check(target.relative[va] == ptr and target.read(".rodata", ptr, length) == path.encode(),
              "target path")
        check(raw == target.read(".data.rel.ro", va, 24), "Location bytes")
        return "location", va, dict(line=line, column=column, path=path, relative=ptr,
                                    source_addend=add+value, raw_hex=raw.hex())
    digits = b"".join(f"{i:02d}".encode() for i in range(100))
    if raw == digits:
        role, va = "digits", DIGITS[group]
    else:
        check(raw == LITERAL, "panic literal")
        role, va = "literal", PANIC[group]
    check(raw == target.read(".rodata", va, len(raw)), "literal data")
    return role, va, dict(length=len(raw), sha256=sha(raw))


def bind(target, registry, dynamic, defs, obj, idx, start, group):
    src, dst = obj.body(idx), target.body(start)
    inst = {i.address+i.size: i for i in MD.disasm(dst, start)}
    linked, rel, sites = bytearray(src), [], []
    for off, typ, add, name, sid, value in obj.relocs(idx):
        check(not value and add == -4 and src[off:off+4] == bytes(4), "object RELA")
        if typ == 2:
            role, va, details = data(obj, sid, target, group)
        elif typ == 9 and name == "memcpy":
            role, va = name, 0x64df508
            check(dynamic[va] == (6, 7, name), "memcpy import")
            details = dict(dynamic=list(dynamic[va]))
        elif typ == 9:
            role, = [s for s in SLOTS if name.endswith(s)]
            va, callee = SLOTS[role]
            check(target.relative[va] == callee, "GOT destination")
            details = dict(relative=callee, callee_sha256=sha(target.body(callee)))
        else:
            check(typ == 4, "PLT32")
            role, = [s for s in DIRECT if s in name]
            va = DIRECT[role][group]
            if sid:
                local, section = obj, sid
                check(defs[name.removeprefix(".text.")][:2] == (obj, sid), "local definition")
            else:
                local, section, _ = defs[name]
            body = local.body(section)
            if role == "11collect_str":
                # The Wave 18 comparison stores the target digest in the registry.
                entry = registry[va]
                rec = entry["source_record"]
                check(role in rec["source_symbol"] and entry["id"] == rec["id"] and
                      va == rec["start"] and target.ends[va] == rec["end"] == entry["end"] and
                      sha(target.body(va)) == entry["target_body_sha256"], "collect_str binding")
                pos = entry["source"]["offset"]
                raw = (ROOT/entry["source"]["path"]).read_bytes()[pos:pos+rec["bytes"]]
                check(sha(raw) == entry["source"]["body_sha256"] == rec["source_body_sha256"] and
                      compare(raw, target.body(va), rec["relocations"])["relocation_qualified"],
                      "collect_str registered comparison")
                details = dict(callee_symbol=rec["source_symbol"], callee_sha256=sha(target.body(va)),
                               target_length=len(raw), payload_status="opaque")
            elif va in registry:
                details = registered(registry, target, va, role)
            else:
                details = dict(callee_sha256=sha(target.body(va)))
                if va in PAYLOAD:
                    details["payload_status"] = "opaque"
            details.update(local_length=len(body), local_sha256=sha(body))
        ins = inst[start+off+4]
        check_operand(ins, typ, start+off-ins.address, va)
        sites.append(dict(pc=ins.address, destination=va, role=role, symbol=name, **details))
        rel.append(dict(offset=off, type=typ, width=4, addend=add))
        struct.pack_into("<i", linked, off, va+add-start-off)
    result = compare(src, dst, rel)
    check(result["relocation_qualified"] and linked == dst, "whole function at target layout")
    check(not compare(bytes([src[0]^1])+src[1:], dst, rel)["relocation_qualified"], "opcode")
    for field in rel:
        wrong = bytearray(linked)
        wrong[field["offset"]] ^= 1
        check(compare(wrong, dst, rel)["relocation_qualified"] and wrong != dst, "changed RELA")
    return dict(relocations=rel, sites=sites, comparison=result, fixed_layout_sha256=sha(linked))


def verify(defs):
    target = Target()
    inv, _ = prior_results(target)
    prior = (PREVIOUS/"records.json").read_bytes()
    check(sha(prior) == "f4c0f7bf797d9396c1a83c14b49f5c29a4aae9816f9e2e90b7c74257f48f7f6d",
          "prior report")
    missing = set(json.loads(prior)["coverage"]["missing"])
    registry = load_registry(set(KEYS+RESERVE+(ESCAPE[0], ESCAPE[2], 0x4fcd860, 0x5076270)))
    dynamic = imports(target)
    ops = {int(r["pc"], 16): r for r in table("operands.tsv")}
    records, buf, seen = [], bytearray(), set()
    direct = set()
    for form, (token, length, cases) in SPECS.items():
        (symbol, (obj, idx, member)), = [(s, d) for s, d in defs.items()
                                         if token in s and len(d[0].body(d[1])) == length]
        check(obj.function(token, length) == (symbol, idx), "section identity")
        src, pos = obj.body(idx), len(buf)
        buf.extend(src)
        if form == "decimal":
            check(src == (HERE.parent/"RE-008-node115-consensus-referenced-helpers"/
                          "integer.bin").read_bytes(), "prior itoa object")
        for start, group in cases:
            if start in ELEMENT+DECIMAL:
                callers = []
                for row in records:
                    for site in row["sites"]:
                        if site["destination"] == start:
                            check(site["local_sha256"] == sha(src) and site["symbol"].removeprefix(".text.") == symbol,
                                  "nested symbol")
                            callers.append(dict(caller=row["start"], pc=site["pc"]))
                check(len(callers) == (32 if start in ELEMENT else 2), "helper references")
            else:
                direct.add(start)
                callers = incoming(target, start, inv, ops)
            bound = bind(target, registry, dynamic, defs, obj, idx, start, group)
            for (_, typ, _, _, sid, _), site in zip(obj.relocs(idx), bound["sites"], strict=True):
                addr = site["destination"]
                if typ == 2 and site["role"] == "location" and addr not in seen:
                    seen.add(addr)
                    target.relative[addr] += 1
                    try:
                        data(obj, sid, target, group)
                    except ValueError as error:
                        check(str(error) == "target path", "pointer control")
                    else:
                        raise ValueError("accepted changed Location pointer")
                    finally:
                        target.relative[addr] -= 1
            records.append(dict(name=form, start=start, end=target.ends[start], member=member,
                                source_symbol=symbol, source_offset=pos, source_body_sha256=sha(src),
                                target_body_sha256=sha(target.body(start)), callers=callers, **bound))
    check(len(missing) == 40 and len(direct) == 10 and direct <= missing, "direct snapshot")
    missing -= direct
    coverage = dict(total=len(inv), matched=len(inv)-len(missing), missing=sorted(missing),
                    total_bytes=sum(int(r["length"]) for r in inv.values()),
                    matched_bytes=sum(int(r["length"]) for a, r in inv.items() if a not in missing))
    # A separate publication comparison owns the same code at this address.
    # Reconcile the two sources while leaving precisely one registry interval.
    shared = records.pop()
    entry = registry[0x5076270]
    check(shared["start"] == entry["start"] and shared["end"] == entry["end"]
          and shared["source_body_sha256"] == entry["source"]["body_sha256"]
          and shared["target_body_sha256"] == entry["target_body_sha256"]
          and shared["comparison"] == entry["source_record"]["comparison"], "shared owner")
    pos = shared.pop("source_offset")
    shared.update(owner=entry["id"], source_hex=buf[pos:].hex())
    return dict(target_sha256=SHA, records=records, rechecked=shared, coverage=coverage), bytes(buf[:pos])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as temp:
        report, binary = verify(compile_arrays(Path(temp)))
    for filename, raw in (("records.json", (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()),
                          ("bodies.bin", binary)):
        path = HERE/filename
        if args.write:
            path.write_bytes(raw)
        stored = path.read_bytes()
        check(stored == raw, filename)
        print(filename, sha(raw))
    rows = report["records"]+[report["rechecked"]]
    print(SHA, len(rows), "FDEs", sum(len(r["callers"]) for r in rows), "references",
          sum(len(r["relocations"]) for r in rows), "RELAs")
    for form in SPECS:
        print(form, Counter(site["role"] for r in rows if r["name"] == form for site in r["sites"]))
    print({k: sum(r["comparison"][k] for r in rows)
           for k in ("bytes", "raw_equal_bytes", "equal_non_relocation_bytes")})
    print("PASS opcode, displacement and Location pointer controls")
    print({k: v for k, v in report["coverage"].items() if k != "missing"})


if __name__ == "__main__":
    main()
