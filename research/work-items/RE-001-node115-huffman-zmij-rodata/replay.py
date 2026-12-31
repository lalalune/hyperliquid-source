"""Rebuild h2 and zmij constants referenced by registered Rust FDEs."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "tools"), str(HERE.with_name("RE-002-node115-data-objects"))]
import objects
import scan
import byte_progress as bp
from byte_progress import require, digest
from fde_extents import fde_extents

INDEX = "research/data-windows.json"
SHARD = "research/data-windows/dep-vendored-crates-huffman-zmij.json"
REPORT = (HERE / "records.json").relative_to(ROOT).as_posix()
SOURCE = (HERE / "compiled.bin").relative_to(ROOT).as_posix()


def decode_table(enc):
    codes = {format(code, f"0{n}b"): i for i, (n, code) in enumerate(struct.iter_unpack("<QQ", enc))}
    prefixes = sorted({code[:i] for code in codes for i in range(len(code))})
    index = {p: i for i, p in enumerate(prefixes)}
    table = bytearray()
    for src in prefixes:
        for nibble in range(16):
            prefix, symbol = src, None
            for bit in f"{nibble:04b}":
                prefix += bit
                if prefix in codes:
                    symbol, prefix = codes[prefix], ""
            if symbol == 256:
                row = (0, 0, 4 + (bool(prefix) and prefix == "1"*len(prefix)))
            else:
                accept = 1 <= len(prefix) <= 7 and prefix == "1"*len(prefix)
                row = (index[prefix], symbol or 0, 2*(symbol is not None)+accept)
            table.extend(struct.pack("<QBB6x", *row))
    return bytes(table)


def referenced(node, registry, frames, f, a, data, count):
    row = registry[f]
    n = row["end"] - f
    require(row["target"] == "node115" and row["component"] == "foundation"
            and row["dependency"] == "vendored-crates" and frames[f] == f+n, "registered FDE")
    src = row["source"]
    raw = node.read(f, n)
    linked = (ROOT / src["path"]).read_bytes()[src["offset"]:src["offset"]+n]
    require(digest(linked) == src["body_sha256"] and digest(raw) == row["target_body_sha256"],
            "linked body")
    rel = row["prior_candidate"]["relocations"]
    path = ROOT / rel["path"]
    record = json.loads(path.read_bytes())["records"][rel["pointer"][1]]
    offset = record["source_offset"]
    body = path.with_name("bodies.bin").read_bytes()[offset:offset+n]
    require(record["start"] == f and digest(body) == record["source_body_sha256"], "input body")
    fields = {}
    for field in record["relocations"]:
        require(field["width"] == 4 and field["kind"] in (2, 4, 9), "relocation")
        fields[field["offset"]] = field
    mask = {j for off in fields for j in range(off, off+4)}
    require(all(i in mask or x == y for i, (x, y) in enumerate(zip(raw, body, strict=True))),
            "unqualified code difference")
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    refs = []
    diff = [i for i, (x, y) in enumerate(zip(raw, linked, strict=True)) if x != y]
    require(len(diff) == (0 if f == 0x5d0e4c0 else 40) and set(diff) <= mask,
            "all differences confined to source relocations")
    print(hex(f), "linked differences", len(diff), flush=True)
    for i in cs.disasm(raw, f):
        if (i.mnemonic != "lea" or i.operands[1].mem.base != capstone.x86.X86_REG_RIP
                or i.address+i.size+i.disp != a):
            continue
        off = i.address-f+i.disp_offset
        require(i.disp_size == 4 and fields[off]["kind"] == 2 and fields[off]["addend"] == -4
                and f+off+i.disp+4 == a, "PC32 placement")
        refs.append([hex(i.address), i.bytes.hex(), off])
    require(len(refs) == count and node.section(a) == node.section(a+len(data)-1) == ".rodata"
            and data == node.read(a, len(data)), "whole table")
    print(hex(a), len(data), digest(data), hex(f), refs, flush=True)
    return dict(va=hex(a), size=len(data), consumer=hex(f), length=n, source_sha256=digest(body),
                target_sha256=digest(raw), linked_differences=diff, refs=refs, data_sha256=digest(data))


def static_data(out):
    folder = out / "b0/x86_64-unknown-linux-gnu/release/deps"
    for obj in objects.load(sorted(folder.glob("*zmij*.o"))):
        for _, (_, _, _, sec, value, n) in obj.funcs:
            if n != 945 or value or digest(obj.body(sec)) != (
                    "9557ae00770e20774bff93dfdbd14e8edd3258f5c5cd10371cbefa5c912edd97"):
                continue
            off, kind, sym, add = obj.rela(sec)[0]
            _, _, _, ro, pos, _ = obj.syms[sym]
            require((off, kind, pos, add) == (64, 2, 0, -4) and not obj.rela(ro)
                    and "STATIC_DATA" in obj.secs[ro][0] and obj.secs[ro][4] == 17152,
                    "zmij data section")
            return obj.body(ro)
    raise ValueError("build 0 required")


def main(out, write):
    require(__debug__, "run without -O to enable h2 checks")
    node = scan.Node()
    frames = {r["start"]: r["end"] for r in fde_extents(node.data)[1] if r["section"] == ".text"}
    registry = {r["start"]: r for r in bp.load_registry(ROOT, "research/byte-windows.json")["windows"]}
    h2 = runpy.run_path(str(HERE.with_name("RE-002-node115-dep-vendored-crates-h2-proof") / "verify.py"))
    require(h2["TARGET"] == scan.SHA256, "digest")
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        tables, _ = h2["build"](Path(tmp).resolve())
    enc, dec = tables[0x487490], tables[0x4884a0]
    require(decode_table(enc) == dec, "decoder from encoder")
    h2["validate_machine"](enc, dec)
    errors = [(i//16, i%16, flags) for i, (_, _, flags) in
              enumerate(struct.iter_unpack("<QBB6x", dec)) if flags & 4]
    require(len(errors) == 15 and [s for s, n, f in errors if f == 5] == [252, 253, 255], "EOS")
    unpadded = bytearray(dec)
    for state, nibble, flags in errors:
        unpadded[256*state+16*nibble+9] = 4
    require(bp.compare_data(unpadded, dec, [], {}, 0x4884a0)["raw_difference_offsets"]
            == [64761, 65017, 65529], "EOS flag negative control")
    print("EOS rows", errors, flush=True)
    rows, records, compiled = [], [], bytearray()
    for f, a, data, count, label in [
            (0x179d760, 0x487490, enc, 2, "h2 encode"),
            (0x179d5b0, 0x4884a0, dec, 3, "h2 decode"),
            (0x5d0e4c0, 0x950b00, static_data(out), 1, "zmij STATIC_DATA")]:
        records.append(referenced(node, registry, frames, f, a, data, count))
        h, n = digest(data), len(data)
        require(data != node.read(a-1, n) and data != node.read(a+1, n), "shift control")
        for off in (0, n//2, n-1):
            bad = bytearray(data)
            bad[off] ^= 1
            require(bp.compare_data(bad, data, [], {}, a)["raw_difference_offsets"] == [off],
                    "bit control")
        rows.append(dict(id=f"node115-h2-zmij-{a:x}", target="node115", component="foundation",
                         dependency="vendored-crates", section=".rodata", address=a, size=n,
                         target_body_sha256=h, source_kind="rustc 1.95.0 h2 0.3.26 or zmij 1.0.23",
                         label=label,
                         boundary_basis="Complete relocation-free input section and PC32 xref",
                         evidence=REPORT, relocations=None,
                         source=dict(path=SOURCE, encoding="binary", offset=len(compiled),
                                     length=n, body_sha256=h)))
        compiled.extend(data)
    print(scan.SHA256, "node #115", flush=True)
    print(len(rows), "sections,", len(compiled), "bytes", flush=True)
    print(digest(compiled), "compiled.bin", flush=True)
    report = (json.dumps(dict(target_sha256=scan.SHA256, sections=records,
                              eos=errors), indent=2)+"\n").encode()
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
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    main(args.out, args.register)
