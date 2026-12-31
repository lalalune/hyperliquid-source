#!/usr/bin/env python3
"""RE-008. Reconstruct the two fixed-width fields and the five hex callees."""
import argparse
import json
import re
from pathlib import Path
import subprocess
import tarfile
import tempfile

from replay import (HERE, ROOT, SHA, MD, X86_OP_IMM, Object, Target, build, check, sha, table,
                    incoming, load_registry, prior_results, resolve, run, KEYS, GROUPS)

VERSION = "impl-serde-0.4.0"
ARCHIVE = "ebc88fc67028ae3db0c853baa36269d398d5f45b6982f95549ff5def78c935cd"
# Translator, string escape, hex prefix, reserve, and incoming FDEs.
RAW = {
    0x26310e0: (0x25bf330, 0x5f3cbb, 0x231e050, [0x259da10]),
    0x4e1c250: (0x50a3510, 0x918564, 0x5963a10, [0x5090aa0]),
    0x2630fd0: (0x25bf330, 0x5f3cbb, 0x231e050, [0x2899ab0, 0x289a6c0]),
    0x3ee7590: (0x46708b0, 0x7c1933, 0x43bd910, [0x3676c40]),
    0x4e1c140: (0x50a3510, 0x918564, 0x5963a10, [0x53655e0]),
}
FIELDS = {0x259da10: ("field20", 0x26310e0, 0x26077c0, 4),
          0x5090aa0: ("optional32", 0x4e1c250, 0x510d230, 5)}


def compile_hex(dest, archive):
    deps = dest / "release/deps"
    args = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
            "-Crelocation-model=pie", f"-Ldependency={deps}"]
    src = dest / VERSION / "src"
    src.mkdir(parents=True)
    check(sha(archive.read_bytes()) == ARCHIVE, "archive digest")
    with tarfile.open(archive, "r:gz") as package:
        for name in ("lib.rs", "serialize.rs"):
            member = package.getmember(f"{VERSION}/src/{name}")
            check(member.isfile(), name)
            (src / name).write_bytes(package.extractfile(member).read())
    serde, = deps.glob("libserde-*.rlib")
    jsonlib, = deps.glob("libserde_json-*.rlib")
    args += ["--extern", f"serde={serde}"]
    source = "/home/ubuntu/hl/code_Mainnet/z_vendor/impl-serde"
    impl = dest / "libimpl_serde.rlib"
    subprocess.run(args+["--crate-type=rlib", "--crate-name=impl_serde", "--cfg", 'feature="std"',
                         f"--remap-path-prefix={src.parent}={source}", src / "lib.rs", "-o", impl],
                   check=True)
    args += ["--extern", f"serde_json={jsonlib}", "--extern", f"impl_serde={impl}"]
    subprocess.run(args+["--crate-type=rlib", "--crate-name=hex_fields", "-Ccodegen-units=16",
                         "-Cllvm-args=-inlinehint-threshold=400", "-Cllvm-args=-enable-load-pre=false",
                         "--out-dir", dest, HERE / "hex_fields.rs"], check=True)
    rlib = dest / "libhex_fields.rlib"
    subprocess.run(args+["--test", "--extern", f"hex_fields={rlib}", "-L", f"dependency={dest}",
                         HERE / "hex_cases.rs", "-o", dest / "hex_cases"], check=True)
    subprocess.run([dest / "hex_cases", "--test-threads=1"], check=True)
    members = subprocess.check_output(["ar", "t", rlib], text=True).splitlines()
    objects = {}
    definitions = {}
    for member in members:
        if not member.endswith(".o"):
            continue
        obj = Object(subprocess.check_output(["ar", "p", rlib, member]))
        objects[member] = obj
        for name, kind, idx, val, size in obj.syms:
            if kind == 2 and val == 0 and size and idx:
                definitions[name] = (obj, idx)
    return objects, definitions


def raw_calls(target, start, parents):
    out = []
    for base in parents:
        call, = [i for i in MD.disasm(target.body(base), base)
                 if i.mnemonic == "call" and i.operands[0].type == X86_OP_IMM
                 and i.operands[0].imm == start]
        out.append(dict(caller=base, pc=call.address, instruction=call.bytes.hex()))
    return out


def verify(target, registry, inv, done, units):
    objects, definitions = units
    ops = {int(r["pc"], 16): r for r in table("operands.tsv")}
    rows, buf, offsets = [], bytearray(), {}
    for start in [*FIELDS, *RAW]:
        if start in FIELDS:
            token, raw, key, count = FIELDS[start]
            msg, loc, reserve = GROUPS[key]
            roles = [("format_escaped_str_contents", RAW[raw][0]), ("serialize_raw", raw),
                     ("literal", msg), ("location", loc-24), ("panic", 0x64df730)]
            check(inv[start]["comparison"] == "unmapped" and start not in done, "prior field")
            refs = incoming(target, start, inv, ops)
        else:
            check(start not in inv, "nested call scope")
            token, count = "serialize_raw", 3
            escape, prefix, reserve, parents = RAW[start]
            roles = [("to_hex_raw", 0x64e4d08), ("format_escaped_str_contents", escape),
                     ("prefix", prefix), ("format_escaped_str_contents", escape)]
            refs = raw_calls(target, start, parents)
        roles += [("do_reserve_and_handle", reserve)] * count
        dst = target.body(start)
        (member, obj, symbol, idx), = [
            (unit, obj, name, i) for unit, obj in objects.items()
            for name, kind, i, val, size in obj.syms if kind == 2 and token in name and
            size == len(dst) and val == 0 and obj.names[i].startswith(".text.")]
        check(obj.function(token, len(dst)) == (symbol, idx), "section extent")
        source = obj.body(idx)
        sites = resolve(obj, idx, target, registry, start, True, {}, roles, definitions)
        if token not in offsets:
            offsets[token] = len(buf)
            buf.extend(source)
        pos = offsets[token]
        check(buf[pos:pos+len(source)] == source, "deduplication")
        rows.append(dict(start=start, end=target.ends[start], name=token, member=member,
                         source_symbol=symbol, source_offset=pos, source_body_sha256=sha(source),
                         target_body_sha256=sha(dst), callers=refs, **sites))
    indexed = {row["start"]: row for row in rows}
    for start, (_, raw, _, _) in FIELDS.items():
        site = indexed[start]["sites"][1]
        check(site["symbol"] == indexed[raw]["source_symbol"] and
              site["local_sha256"] == indexed[raw]["source_body_sha256"] and
              indexed[raw]["callers"][0]["pc"] == start+indexed[start]["relocations"][1]["offset"]-1,
              "cross-unit hex writer")
    matched = done | set(FIELDS)
    coverage = dict(total=len(inv), matched=len(matched), missing=sorted(set(inv)-matched),
                    total_bytes=sum(int(r["length"]) for r in inv.values()),
                    matched_bytes=sum(int(inv[s]["length"]) for s in matched))
    return dict(target_sha256=SHA, archive_sha256=ARCHIVE, records=rows, coverage=coverage), bytes(buf)


def comparable(report):
    # Only the ThinLTO discriminator on this local string-escaping symbol
    # changed between Cargo homes. The actual symbol was already resolved
    # within the same rlib, including the hash of its complete definition.
    pattern = rb'("symbol": "_ZN10serde_json3ser27format_escaped_str_contents17h[0-9a-f]{16}E)\.llvm\.[0-9]+(")'
    raw = set(re.findall(rb'"symbol": "(_ZN10serde_json3ser27format_escaped_str_contents[^"]+)"', report))
    check(len(raw) == 1, "inconsistent escape references")
    canonical, count = re.subn(pattern, rb'\1\2', report)
    check(count == 12, "escaped key call count")
    return canonical


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    archive = args.archive or next((Path.home()/".cargo/registry/cache").glob(f"*/{VERSION}.crate"))
    target = Target()
    inv, done = prior_results(target)
    addresses = {addr for va in KEYS for addr in (*KEYS[va], va, GROUPS[KEYS[va][0]][2])}
    registry = load_registry(addresses | {0x2eabb50, 0x46708b0, 0x43bd910})
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        dest = Path(tmp)
        numeric, buf = run(build(dest), target, registry, inv, done)
        check(numeric == json.loads((HERE / "records.json").read_bytes()) and
              buf == (HERE / "bodies.bin").read_bytes(), "numeric replay")
        done.update(r["start"] for r in numeric["records"])
        result, source = verify(target, registry, inv, done, compile_hex(dest, archive))
    for name, data in [("hex.json", (json.dumps(result, indent=2, sort_keys=True)+"\n").encode()),
                       ("hex.bin", source)]:
        if args.write:
            (HERE / name).write_bytes(data)
        reference = (HERE / name).read_bytes()
        if name == "hex.json":
            check(comparable(reference) == comparable(data), "hex report")
            if reference != data:
                print("Local ThinLTO escape symbol suffix changed, stored report", sha(reference))
        else:
            check(reference == data, name)
        print(name, sha(data))
    rows = result["records"]
    print(SHA, len(rows), "functions", sum(len(r["callers"]) for r in rows), "incoming calls",
          sum(len(r["relocations"]) for r in rows), "RELA fields")
    print({key: sum(r["comparison"][key] for r in rows)
           for key in ("bytes", "raw_equal_bytes", "equal_non_relocation_bytes")})
    print("PASS numeric replay, cross-unit references and corruptions")
    print({k: v for k, v in result["coverage"].items() if k != "missing"})


if __name__ == "__main__":
    main()
