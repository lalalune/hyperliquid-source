"""Recheck libcore power and Unicode tables and disambiguate panic strings by xrefs."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "tools"), str(HERE.with_name("RE-002-node115-data-objects"))]
import objects
import scan
import byte_progress as bp
from byte_progress import require, digest
from fde_extents import fde_extents

ARCHIVE = "ab33e4effb345047ed8302d2d278518b04ab70d53f21cc9924066394bfc8d4e2"
INDEX = "research/data-windows.json"
SHARD = "research/data-windows/dep-rust-core-unicode-panic.json"
REPORT = (HERE / "records.json").relative_to(ROOT).as_posix()
SOURCE = (HERE / "compiled.bin").relative_to(ROOT).as_posix()


def analyze():
    node = scan.Node()
    lib = subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir"], text=True)
    archive, = Path(lib.strip()).glob("libcore-*.rlib")
    require(digest(archive.read_bytes()) == ARCHIVE, "rustc 1.95.0 x86-64 libcore")
    frames = {r["start"]: r["end"] for r in fde_extents(node.data)[1] if r["section"] == ".text"}
    targets = defaultdict(dict)
    for row in bp.load_registry(ROOT, "research/byte-windows.json")["windows"]:
        f = row["start"]
        if (row.get("dependency") != "rust-core" or row.get("comparison_mode") == "extent-mismatch"
                or not (f == 0x167c730 or 0x1681aa0 <= f <= 0x1681e80 or 0x16827c0 <= f <= 0x1682df0)):
            continue
        n = row["end"]-f
        raw = node.read(f, n)
        require(row["target"] == "node115" and frames[f] == f+n
                and digest(raw) == row["target_body_sha256"], "registered FDE")
        targets[n][f] = raw

    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    dynamic = node.relocations()
    matches, rejects = {}, []
    for obj in objects.load([archive]):
        for _, (name, _, _, sec, value, size) in obj.funcs:
            if not ("13compute_float" in name or "7unicode" in name or "11panic_const" in name):
                continue
            if value or size != obj.secs[sec][4]:
                continue
            fields = obj.rela(sec)
            if any(t not in (2, 4, 9, 41, 42) for _, t, _, _ in fields):
                continue
            body = obj.body(sec)
            for f, raw in targets[size].items():
                diff = {i for i, (x, y) in enumerate(zip(body, raw, strict=True)) if x != y}
                for off, _, _, _ in fields:
                    diff.difference_update(range(off, off+4))
                if diff:
                    continue
                insns = list(cs.disasm(raw, f))
                require(sum(i.size for i in insns) == size, "complete decode")
                rip = {i.address+i.disp_offset-f: i for i in insns
                       if i.mnemonic in ("lea", "mov") and len(i.operands) == 2
                       and i.operands[1].type == capstone.x86.X86_OP_MEM
                       and i.operands[1].mem.base == capstone.x86.X86_REG_RIP}
                for off, kind, sym, add in fields:
                    s = obj.syms[sym]
                    ro = s[3]
                    if kind not in (2, 9) or not 0 < ro < len(obj.secs) or off not in rip:
                        continue
                    section = obj.secs[ro][0]
                    if not section.startswith(".rodata.") or obj.rela(ro):
                        continue
                    i = rip[off]
                    destination = f + off + 4 + i.disp
                    if kind == 9:
                        require(i.mnemonic == "mov" and add == -4 and
                                dynamic[destination][:2] == (8, ""), "expected RELATIVE slot")
                        a = dynamic[destination][2] - s[4]
                    else:
                        require(i.mnemonic == "lea", "PC32 data reference")
                        a = destination - s[4] - add - 4
                    data = obj.body(ro)
                    require(i.address+i.size == f+off+4 and 0 <= s[4]+add+4 < len(data)
                            and node.section(a) == node.section(a+len(data)-1) == ".rodata",
                            "section or xref boundary")
                    if data != node.read(a, len(data)):
                        rejects.append([hex(a), hex(f), name, data.hex()])
                        continue
                    record = matches.setdefault(a, dict(va=hex(a), size=len(data), section=section,
                                                        data=data, refs=[]))
                    require(record["data"] == data, "alias mismatch")
                    record["refs"].append(dict(consumer=hex(f), symbol=name, code_sha256=digest(body),
                                               instruction=hex(i.address), raw=i.bytes.hex(),
                                               kind=kind, operand=hex(destination),
                                               symbol_offset=s[4], addend=add))
    return node, matches, rejects


def powers(matches):
    # Independent integer characterization of the distributed table.
    data = matches[0x46f8d0]["data"]
    generated = bytearray()
    ceil_indices = []
    for k in range(-342, 309):
        power = 5**abs(k)
        bits = power.bit_length()
        if k < 0:
            value = (1 << (127+bits)) // power
            if bits <= 64:
                ceil_indices.append(k)
                value += 1
        else:
            value = (power << 128) >> bits
        generated.extend(struct.pack("<QQ", value >> 64, value & ((1 << 64)-1)))
    require(generated == data and ceil_indices == list(range(-27, 0)), "power table")
    print(len(data)//16, "normalized powers, reciprocal ceiling from -27 to -1", flush=True)


def cases(matches):
    lower, upper, extra = (matches[a]["data"] for a in (0x47224c, 0x474ffc, 0x47808c))
    low, high = (list(struct.iter_unpack("<II", data)) for data in (lower, upper))
    for pairs in (low, high):
        require(all(x[0] < y[0] for x, y in zip(pairs, pairs[1:])), "case key order")
    require([(a, b) for a, b in low if b > 0x10ffff] == [(0x130, 0x400000)], "lower expansion")
    triples = list(struct.iter_unpack("<III", extra))
    indices = [b & 0x3fffff for _, b in high if b > 0x10ffff]
    require(indices == list(range(len(triples))) and len(triples) == 102
            and dict(high)[0xdf] == 0x400000 and triples[0] == (83, 83, 0), "upper expansion")
    print(len(low), "lower pairs,", len(high), "upper pairs,", len(triples), "expansion triples", flush=True)


def main(write):
    node, matches, rejects = analyze()
    powers(matches)
    cases(matches)
    require(len(matches) == 30 and len(rejects) == 13, "comparison population")
    rows, records, compiled = [], [], bytearray()
    for a, r in sorted(matches.items()):
        data = r.pop("data")
        h, n = digest(data), len(data)
        require(data != node.read(a-1, n) and data != node.read(a+1, n), "shift control")
        for off in (0, n//2, n-1):
            bad = bytearray(data)
            bad[off] ^= 1
            require(bp.compare_data(bad, data, [], {}, a)["raw_difference_offsets"] == [off],
                    "bit control")
        records.append(r)
        rows.append(dict(id=f"node115-rust-core-data-{a:x}", target="node115", component="foundation",
                         dependency="rust-core", section=".rodata", address=a, size=n,
                         target_body_sha256=h, source_kind="rustc 1.95.0 sysroot libcore",
                         label=("Panic message " if "11panic_const" in r["refs"][0]["symbol"]
                                else "Power of five " if a == 0x46f8d0 else "Unicode table ") + hex(a),
                         boundary_basis="Complete relocation-free input section and PC32 xref",
                         evidence=REPORT, relocations=None,
                         source=dict(path=SOURCE, encoding="binary", offset=len(compiled),
                                     length=n, body_sha256=h)))
        compiled.extend(data)
    print(scan.SHA256, "node #115", flush=True)
    print(len(rows), "sections,", len(compiled), "bytes,", sum(len(r["refs"]) for r in records),
          "xrefs,", len(rejects), "wrong literals", flush=True)
    print(digest(compiled), "compiled.bin", flush=True)
    report = (json.dumps(dict(target_sha256=scan.SHA256, archive_sha256=ARCHIVE, sections=records,
                              different_literals=rejects), indent=2)+"\n").encode()
    index = json.loads((ROOT / INDEX).read_bytes(), object_pairs_hook=bp.unique_object)
    require(index["targets"]["node115"]["sha256"] == scan.SHA256, "target")
    shard = dict(schema_version=1, windows=[], data_windows=rows)
    if write:
        (ROOT / SOURCE).write_bytes(compiled)
        (ROOT / REPORT).write_bytes(report)
        (ROOT / SHARD).write_text(json.dumps(shard, indent=2)+"\n")
        index["evidence_sha256"].update({SOURCE:digest(compiled), REPORT:digest(report)})
        if SHARD not in index.setdefault("shards", []):
            index["shards"].append(SHARD)
        (ROOT / INDEX).write_text(json.dumps(index, indent=2)+"\n")
    require((ROOT / SOURCE).read_bytes() == compiled and (ROOT / REPORT).read_bytes() == report
            and bp.load_registry(ROOT, SHARD) == shard and SHARD in index["shards"], "replay")
    components = json.loads((ROOT / "research/components.json").read_bytes())["components"]
    coverage = bp.load_coverage(ROOT, INDEX, components)
    checked = [r for r in coverage["data_windows"] if r["evidence"] == REPORT]
    require(len(checked) == len(rows) and all(r["raw_equal"] and not r["relocation_bytes"]
            for r in checked), "coverage")
    print("Raw equal without masks. Both shifts and three bit flips rejected for every section.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--register", action="store_true")
    main(parser.parse_args().register)
