"""Static #115 comparison for history pair destruction on two unwind paths."""
import argparse
import json
from pathlib import Path
import runpy
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
base = runpy.run_path(str(HERE.parent / "RE-009-node115-abci-history-entry-cleanup/verify.py"))
r, unit = base["r"], base["unit"]
require, sha = r.require, r.sha
PAIR = "drop_in_place$LT$$LP$u64$C$paired..Entry$RP$$GT$17h"
VEC = "drop_in_place$LT$alloc..vec..Vec$LT$$LP$u64$C$paired..Entry"
SLICE = "drop_in_place$LT$$u5b$$LP$u64$C$paired..Entry"
PATHS = {
    0x2754C70: {0x2754DAF: 0x2DBE650, 0x2754DF0: 0x2DD0070},
    0x2DBE650: {0x2DBE6FE: 0x2373100, 0x2DBE824: 0x24BEFA0, 0x2DBE837: 0x24FED70},
    0x2DD0070: {0x2DD0277: 0x2373100},
    0x2373100: {0x23733AC: 0x22FFD20},
    0x22FFD20: {0x22FFD4D: 0x22FBDA0, 0x22FFDAD: 0x22FBDA0},
    0x24BEFA0: {0x24BF0C1: 0x24AAAA0},
    0x24FED70: {0x24FEDDD: 0x24AAAA0, 0x24FEDFD: 0x24AAAA0, 0x24FEE2C: 0x24AAAA0,
                0x24FEE4D: 0x24AAAA0, 0x24FEE5D: 0x24B1570},
    0x24B1570: {0x24B158D: 0x24AAAA0, 0x24B15BC: 0x24AAAA0},
}


def audit(out, write):
    t = r.Target()
    print("RE-009 #3923 node #115", sha(t.data))
    plt, glob = r.imports(t), r.globs(t)
    calls = {}
    for a, edges in PATHS.items():
        body = t.body(a)
        decoded = {i.address: i for i in t.disassemble(a, body)}
        for site, dest in edges.items():
            ins = decoded[site]
            require(ins.mnemonic == "call" and ins.operands[0].imm == dest, hex(site))
            calls[hex(site)] = [hex(a), hex(a + len(body)), ins.bytes.hex(), hex(dest)]
    print("verified direct calls", len(calls))
    records, helpers, blob = [], [], bytearray()
    for count, a, caller, token, other in (
            (5, 0x22FBDA0, 0x22FFD20, VEC, 0x24AAAA0),
            (4, 0x24AAAA0, 0x24B1570, SLICE, 0x22FBDA0)):
        flags = ["-Clto=thin", f"-Ccodegen-units={count}"]
        first, second = out / "first", out / "second"
        for folder in (first, second):
            r.build(HERE / "paired.rs", folder, flags)
        pair = unit(first, PAIR)
        parent = unit(first, token)
        rows = unit(first, base["TREE"], 849)
        members = unit(first, base["TREE"], 139)
        drain = unit(first, base["DRAIN"])
        r.CODE = {dest: ((u[1],), pending) for dest, u, pending in (
            (a, pair, False), (0x246E590, rows, True), (0x246E3A0, members, False),
            (0x2447F90, drain, True))}
        print("CGUs", count)
        for va, obj_data in ((a, pair), (caller, parent), (0x246E3A0, members)):
            obj, sym, body, fields = obj_data
            require(unit(second, sym)[1:] == obj_data[1:], "two-build difference")
            native = t.body(va)
            require(len(body) == len(native), hex(va))
            rel = [f for f, _, _ in fields]
            result = r.compare(body, native, rel)
            require(result["relocation_qualified"], hex(va))
            links = r.bind(t, plt, glob, va, native, obj, fields)
            r.mutations(t, va, body, native, rel)
            row = dict(start=va, end=va + len(body), cgu=count, symbol=sym,
                       source_length=len(body), source_body_sha256=sha(body),
                       target_body_sha256=sha(native), comparison=result, links=links,
                       relocations=rel)
            print(hex(va), len(body), "raw", result["raw_equal_bytes"], "outside RELA",
                  result["equal_non_relocation_bytes"], "/", result["non_relocation_bytes"],
                  "offsets", [f["offset"] for f in rel])
            if va != a:
                helpers.append(row)
                continue
            row["unwind"] = base["unwind"](t, va, obj, sym)
            row["source_offset"] = len(blob)
            blob.extend(body)
            records.append(row)
            control = r.compare(body, t.body(other), rel)
            require(not control["relocation_qualified"], "exchanged copies accepted")
            row["wrong_copy"] = dict(start=other, comparison=control)
            print("exchanged pair rejected", len(control["non_relocation_difference_offsets"]),
                  "differences outside RELA")
    require(records[0]["source_body_sha256"] != records[1]["source_body_sha256"], "same code")
    print("opcode and displacement controls passed, two builds per CGU count, pair CFI and LSDA verified")
    data = dict(target_sha256=sha(t.data), xrefs=calls, records=records, helpers=helpers)
    for name, payload in (("bodies.bin", bytes(blob)),
                          ("compiled.json", (json.dumps(data, indent=2, sort_keys=True) + "\n").encode())):
        path = HERE / name
        if write:
            path.write_bytes(payload)
        require(path.read_bytes() == payload, name)
        print(name, sha(payload))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    (r.ROOT / "work").mkdir(exist_ok=True)
    with TemporaryDirectory(dir=r.ROOT / "work") as folder:
        audit(Path(folder), parser.parse_args().write)
