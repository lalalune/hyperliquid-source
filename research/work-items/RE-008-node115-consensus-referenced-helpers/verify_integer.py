#!/usr/bin/env python3
"""RE-008, #115. Resolve the decimal formatter shared by four pending fields."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import tarfile
import tempfile

from verify_helpers import THIS, ROOT, SHA, Object, Target, MD, check, compare, sha, table

CRATE = "itoa-1.0.11"
ARCHIVE = "49f1f14873335454500d59611f1cf4a4b0f786f9ac11f4312a78e4cf2566695b"
PREFIX = "/home/ubuntu/hl/code_Mainnet/z_vendor/itoa"
# Formatter VA, digit-pair array, panic Location, (caller VA, call operand offset).
CASES = [(0x2e06970, 0x616eed, 0x6451aa0, [(0x25b0f10, 80), (0x25b8c60, 179)]),
         (0x54282a0, 0x9254ea, 0x64a7ff0, [(0x5068480, 80), (0x50783d0, 179)])]


def build(archive, path):
    src = path / CRATE / "src"
    src.mkdir(parents=True)
    with tarfile.open(archive, "r:gz") as package:
        for name in ("lib.rs", "udiv128.rs"):
            member = package.getmember(f"{CRATE}/src/{name}")
            check(member.isfile(), name)
            (src / name).write_bytes(package.extractfile(member).read())
    flags = ["rustc", "+1.95.0", "-Copt-level=3", "-Ccodegen-units=1", "-Coverflow-checks=yes",
             "-Crelocation-model=pie", "--edition=2021", "--crate-type=rlib",
             f"--remap-path-prefix={src.parent}={PREFIX}"]
    subprocess.run(flags+["--crate-name", "itoa", str(src/"lib.rs"), "-o", "libitoa.rlib"],
                   cwd=path, check=True)
    subprocess.run(flags+["--extern", "itoa=libitoa.rlib", "--emit=obj", str(THIS/"integer.rs"),
                          "-o", "integer.o"], cwd=path, check=True)
    return Object((path/"integer.o").read_bytes())


def verify(obj, target):
    symbol, idx = obj.function("Sealed$u20$for$u20$u64$GT$5write", 322)
    src = obj.body(idx)
    links = list(obj.relocs(idx))
    rel = [dict(offset=off, type=typ, width=4, addend=add) for off, typ, add, *_ in links]
    prior = {int(r["start"], 16): r for r in table("helpers.tsv")}
    rows = []
    for start, digits, location, callers in CASES:
        dst = target.body(start)
        result = compare(src, dst, rel)
        check(result["relocation_qualified"], "decimal body")
        pcs = []
        for va, off in callers:
            code = target.body(va)
            check(sha(code) == prior[va]["target_sha256"] and prior[va]["comparison"] == "unmapped",
                  "caller hash")
            ins, = [i for i in MD.disasm(code, va) if i.address == va+off-1]
            check(ins.mnemonic == "call" and ins.bytes[0] == 0xe8 and
                  ins.operands[0].imm == start, "caller destination")
            pcs.append(ins.address)
        rebuilt, sites = bytearray(src), []
        destinations = [digits]*3+[location, 0x64df848, location, 0x64df520]
        for dest, (off, typ, add, name, sid, value) in zip(destinations, links, strict=True):
            check(add == -4 and not value and src[off:off+4] == bytes(4), "object RELA")
            site = dict(destination=dest, object_symbol=name)
            if dest == digits:
                data = "".join(f"{i:02}" for i in range(100)).encode()
                check(typ == 2 and obj.body(sid) == data == target.read(".rodata", dest, 200),
                      "decimal pairs")
                site["literal_sha256"] = sha(data)
            elif dest == location:
                path = (PREFIX+"/src/lib.rs").encode()
                (p, k, a, _, i, v), = obj.relocs(sid)
                check(typ == 2 and (p, k) == (0, 1) and
                      obj.body(i)[a+v:a+v+len(path)] == path and
                      target.relative[dest] == 0x43eb44 and
                      target.read(".rodata", 0x43eb44, len(path)) == path, "path binding")
                check(obj.body(sid) == target.read(".data.rel.ro", dest, 24) ==
                      struct.pack("<QQII", 0, len(path), 224, 1), "Location")
                site.update(relative=0x43eb44, path=path.decode(), line=224, column=1)
            else:
                token, actual = {0x64df848: ("panic_const_sub_overflow", 0x1681e40),
                                 0x64df520: ("panic_const_add_overflow", 0x1681da0)}[dest]
                check(typ == 9 and name.endswith(token) and target.relative[dest] == actual, token)
                site.update(relative=actual, callee_sha256=sha(target.body(actual)))
            sites.append(site)
            struct.pack_into("<i", rebuilt, off, dest+add-start-off)
        check(rebuilt == dst, "fixed positions")
        for r in rel:
            bad = bytearray(rebuilt)
            bad[r["offset"]] ^= 1
            check(bad != dst and compare(bad, dst, rel)["relocation_qualified"], "operand mutation")
        check(not compare(bytes([src[0]^1])+src[1:], dst, rel)["relocation_qualified"], "opcode")
        rows.append(dict(start=start, end=start+len(dst), reference_pcs=pcs, source_symbol=symbol,
                         target_body_sha256=sha(dst), source_body_sha256=sha(src), source_offset=0,
                         comparison=result, relocations=rel, sites=sites))
    return dict(target_sha256=SHA, archive_sha256=ARCHIVE, records=rows), src


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--archive", type=Path)
    args = parser.parse_args()
    archive = args.archive or next((Path.home()/".cargo/registry/cache").glob(f"*/{CRATE}.crate"))
    check(sha(archive.read_bytes()) == ARCHIVE, "itoa archive")
    target, runs = Target(), []
    for _ in range(2):
        with tempfile.TemporaryDirectory(dir=ROOT/"work") as temp:
            runs.append(verify(build(archive, Path(temp)), target))
    check(runs[0] == runs[1], "integer builds")
    doc, code = runs[0]
    for filename, data in [("integer.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()),
                           ("integer.bin", code)]:
        if args.write:
            (THIS/filename).write_bytes(data)
        check((THIS/filename).read_bytes() == data, filename)
        print(filename, sha(data))
    print(SHA, "2 decimal helpers, 644 bytes, 14 operands, 4 callers",
          sum(r["comparison"]["raw_equal_bytes"] for r in doc["records"]), "raw equal")
    print("PASS two offline builds, digit tables, Locations, overflow targets, mutations")


if __name__ == "__main__":
    main()
