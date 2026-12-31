"""Reproduce six public curve25519-dalek-ng objects from registered code consumers."""
import argparse
import json
from pathlib import Path
import re
import struct
import sys
import tarfile
import tomllib

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "tools"), str(HERE.with_name("RE-002-node115-data-objects"))]
import objects
import scan
import byte_progress as bp
from byte_progress import require, digest
from fde_extents import fde_extents

LINK = HERE.with_name("RE-002-node115-curve25519-link")
INDEX = "research/data-windows.json"
SHARD = "research/data-windows/dep-vendored-crates-dalek.json"
REPORT = (HERE / "records.json").relative_to(ROOT).as_posix()
SOURCE = (HERE / "compiled.bin").relative_to(ROOT).as_posix()


def literals(archive):
    lock = HERE.with_name("RE-002-node115-thinlto-std-vendor-census") / "sv1/Cargo.lock"
    package, = (p for p in tomllib.loads(lock.read_text())["package"]
                if p["name"] == "curve25519-dalek-ng" and p["version"] == "4.1.1")
    require(digest(archive.read_bytes()) == package["checksum"], "locked crate archive")
    with tarfile.open(archive) as crate:
        base = "curve25519-dalek-ng-4.1.1/"
        require(crate.extractfile(base+"LICENSE").read() == (LINK/"CURVE-LICENSE").read_bytes(),
                "license")
        src = crate.extractfile(base+"src/backend/serial/u64/constants.rs").read().decode()
    result = {}
    for name in ("SQRT_M1", "AFFINE_ODD_MULTIPLES_OF_BASEPOINT", "RR", "R", "EDWARDS_D2", "EDWARDS_D"):
        fragment = src.split("const "+name+":", 1)[1].split(";", 1)[0]
        arrays = re.findall(r"(?:FieldElement51|Scalar52)\(\[([^\]]+)\]\)", fragment)
        count = 64*3 if name.startswith("AFFINE") else 1
        require(len(arrays) == count, "input count")
        if count > 1:
            require(re.findall(r"(\w+): FieldElement51", fragment) ==
                    ["y_plus_x", "y_minus_x", "xy2d"] * 64, "point layout")
        data = b"".join(struct.pack("<5Q", *(int(x, 0) for x in a.split(",") if x.strip()))
                        for a in arrays)
        result[data] = name
    require(len(result) == 6, "distinct literals")
    return result, package["checksum"]


def main(out, archive, write):
    node = scan.Node()
    names, crate_hash = literals(archive)
    lib, = (out/"rlib/x86_64-unknown-linux-gnu/release/deps").glob("libcurve25519_dalek_ng-*.rlib")
    paths = [lib, *sorted((out/"objs").glob("curve_probe.curve25519_dalek_ng-*.rcgu.o.rcgu.o"))]
    by_hash = {}
    inputs = list(objects.load(paths))
    for obj in inputs:
        for _, (symbol, _, _, sec, value, size) in obj.funcs:
            if not value and len(obj.body(sec)) == size:
                by_hash.setdefault(digest(obj.body(sec)), []).append((obj, sec, symbol))
    linked = (LINK/"linked-code.bin").read_bytes()
    link = json.loads((LINK/"linked-comparison.json").read_bytes())
    require(link["target_sha256"] == scan.SHA256, "source link")
    windows = {r["id"]:r for r in bp.load_registry(ROOT, "research/byte-windows.json")["windows"]}
    frames = {(r["start"], r["end"]) for r in fde_extents(node.data)[1]}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    units, refs = {}, {}
    for row in link["records"]:
        fields = [f for f in row["fields"] if "byte constant" in f["name"]]
        if not fields:
            continue
        pos, length = row["offset"], row["length"]
        f = link["base"]+pos
        reg = windows[row["id"]]
        raw = linked[pos:pos+length]
        require(reg["target"] == "node115" and reg["start"] == f and reg["end"] == f+length
                and (f, f+length) in frames and reg["dependency"] == "vendored-crates"
                and reg["target_body_sha256"] == row["sha256"] == digest(raw)
                and raw == node.read(f, length), "registered FDE")
        insns = {i.address+i.disp_offset-f:i for i in cs.disasm(raw, f) if i.disp_size == 4}
        candidates = by_hash[row["unlinked_sha256"]]
        for field in fields:
            off = field["offset"]
            i = insns[off]
            require(i.mnemonic == "lea" and i.operands[1].mem.base == capstone.x86.X86_REG_RIP
                    and i.disp_offset+4 == i.size, "RIP-relative LEA")
            a = i.address + i.size + i.disp
            require(a == field["destination"] and field["kind"] == 2 and field["addend"] == -4,
                    "linked operand")
            hits = set()
            for obj, sec, symbol in candidates:
                (offset, kind, sym, add), = (r for r in obj.rela(sec) if r[0] == off)
                require((kind, add) == (2, -4), "PC32 field")
                name, _, _, ro, val, size = obj.syms[sym]
                owner = obj
                if not ro:
                    owner, = (o for o in inputs if name in o.globals)
                    _, _, _, ro, val, size = owner.syms[owner.globals[name]]
                data = owner.body(ro)
                require(owner.secs[ro][0].startswith(".rodata") and not val
                        and size in (0, len(data)) and not owner.rela(ro)
                        and data in names, "complete input section")
                hits.add(data)
            # Identical code bodies can have different data bindings. Require unanimity here.
            data, = hits
            n = len(data)
            require(field["name"] == f"{n}-byte constant {digest(data)}"
                    and node.section(a) == node.section(a+n-1) == ".rodata"
                    and data == node.read(a, n) and units.setdefault(a, data) == data, "literal")
            refs.setdefault(a, []).append(dict(consumer=hex(f), lea=hex(i.address),
                instruction=i.bytes.hex(), offset=off, addend=-4, code_sha256=row["unlinked_sha256"]))
            print(hex(f), hex(i.address), i.bytes.hex(), hex(a), names[data], flush=True)
    require(set(units.values()) == names.keys() and len(units) == 6
            and sum(map(len, refs.values())) == 15, "all inputs")
    rows, records, compiled = [], [], bytearray()
    for a, data in sorted(units.items()):
        h, n = digest(data), len(data)
        require(a == 0x479408+len(compiled) and data != node.read(a-1, n)
                and data != node.read(a+1, n), "contiguous placement and shift controls")
        for off in (0, n//2, n-1):
            bad = bytearray(data)
            bad[off] ^= 1
            require(bp.compare_data(bad, data, [], {}, a)["raw_difference_offsets"] == [off],
                    "bit control")
        print(hex(a), n, names[data], h, flush=True)
        records.append(dict(address=hex(a), size=n, source=names[data], sha256=h, refs=refs[a]))
        rows.append(dict(id=f"node115-dalek-{a:x}", target="node115", component="foundation",
                         dependency="vendored-crates", section=".rodata", address=a, size=n,
                         target_body_sha256=h, source_kind="rustc 1.95.0 rlib and ThinLTO",
                         label="curve25519-dalek-ng 4.1.1 "+names[data],
                         boundary_basis="Complete input section, locked u64 literals and PC32 LEAs",
                         evidence=REPORT, relocations=None,
                         source=dict(path=SOURCE, encoding="binary", offset=len(compiled),
                                     length=n, body_sha256=h)))
        compiled.extend(data)
    print(scan.SHA256, "node #115", flush=True)
    print(len(rows), "sections,", len(compiled), "bytes", flush=True)
    print(digest(compiled), "compiled.bin", flush=True)
    report = (json.dumps(dict(target_sha256=scan.SHA256, crate_sha256=crate_hash,
                              sections=records), indent=2)+"\n").encode()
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
    parser.add_argument("out", type=Path)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    main(args.out, args.archive, args.register)
