"""Trace ICU 1.5 data via the registered host parser and compiled IDNA inputs."""
import argparse
import ast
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
URL = HERE.with_name("RE-002-node115-url-source-link")
sys.path[:0] = [str(ROOT / "tools"), str(HERE.with_name("RE-002-node115-data-objects"))]
import objects
import scan
import byte_progress as bp
from byte_progress import require, digest
from fde_extents import fde_extents

INDEX = "research/data-windows.json"
SHARD = "research/data-windows/dep-vendored-crates-icu.json"
REPORT = (HERE / "records.json").relative_to(ROOT).as_posix()
SOURCE = (HERE / "compiled.bin").relative_to(ROOT).as_posix()
F = 0x5d0bf20


def macros():
    lock = (URL / "probe/Cargo.lock").read_bytes()
    require(digest(lock) == "cb2e26304828c0b73aba301b642477ac64251851caa74499d3cbe00e4776c9b1",
            "probe lock")
    result = {}
    for pkg in tomllib.loads(lock.decode())["package"]:
        if pkg["name"] not in ("icu_normalizer_data", "icu_properties_data"):
            continue
        crate = pkg["name"] + "-" + pkg["version"]
        path, = Path.home().glob(".cargo/registry/cache/*/" + crate + ".crate")
        require(digest(path.read_bytes()) == pkg["checksum"], "archive checksum")
        print(crate, pkg["checksum"], flush=True)
        with tarfile.open(path) as tar:
            for member in tar:
                if not member.name.endswith(".rs.data"):
                    continue
                name = Path(member.name).name.split(".")[0]
                if not (name.startswith("normalizer_") or name in ("props_gc_v1", "props_bc_v1",
                                                                  "props_jt_v1")):
                    continue
                text = tar.extractfile(member).read().decode()
                for j, literal in enumerate(re.findall(r'b"(?:[^"\\]|\\.)*"', text)):
                    raw = ast.literal_eval(literal)
                    if len(raw) >= 100:
                        require(raw not in result, "ambiguous source table")
                        result[raw] = (name, j)
    return result


def resolve(obj, sym, definitions):
    name, _, _, sec, val, _ = obj.syms[sym]
    if sec:
        return obj, sec, val
    return definitions[name]


def analyze(out):
    node = scan.Node()
    raw = node.read(F, 2115)
    row, = (r for r in bp.load_registry(ROOT, "research/byte-windows.json")["windows"]
            if r["target"] == "node115" and r["start"] == F)
    frame, = (r for r in fde_extents(node.data)[1] if r["start"] == F)
    require(frame["end"] == row["end"] == F+len(raw) and row["component"] == "foundation"
            and row["dependency"] == "vendored-crates" and digest(raw) == row["target_body_sha256"],
            "registered FDE")
    report = json.loads((URL / "linked-comparison.json").read_bytes())
    prior, = (r for r in report["records"] if r["start"] == F)
    linked = (URL / "linked-code.bin").read_bytes()[prior["offset"]:prior["offset"]+len(raw)]
    require(linked == raw and report["target_sha256"] == scan.SHA256, "URL code")
    folder = out / "x86_64-unknown-linux-gnu/release/deps"
    objs = list(objects.load(sorted(folder.glob("url_link-*.rcgu.o.rcgu.o"))))
    definitions = {name: (obj, sec, val) for obj in objs for name, _, _, sec, val, _ in obj.syms
                   if name and 0 < sec < len(obj.secs)}
    obj, sec = next((o, s) for o in objs for _, (name, _, _, s, v, n) in o.funcs
                    if "Host5parse" in name and n == len(raw) and not v
                    and digest(o.body(s)) == prior["unlinked_sha256"])
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    leas = {i.address+i.disp_offset-F: i for i in cs.disasm(raw, F)
            if i.mnemonic == "lea" and i.disp_size == 4
            and i.operands[1].mem.base == capstone.x86.X86_REG_RIP}
    source = macros()
    dynamic = node.relocations()
    result = {}
    code = obj.body(sec)
    end = 0
    for off, kind, sym, add in obj.rela(sec):
        require(kind in (2, 4, 9, 41, 42) and end <= off and raw[end:off] == code[end:off]
                and not any(code[off:off+4]), "consumer field")
        end = off+4
        if kind != 2 or off not in leas:
            continue
        lea = leas[off]
        parent = F+off+lea.disp-add
        if not 0x6460818 <= parent <= 0x64609b8:
            continue
        o, s, value = resolve(obj, sym, definitions)
        require(add == -4 and value == 0 and o.secs[s][0].startswith(".data.rel.ro.")
                and lea.address+lea.size == F+off+4, "descriptor operand")
        refs = o.rela(s)
        require([r[0] for r in refs] in ([0], [0, 24]), "child positions")
        for pos, typ, index, extra in refs:
            child, ro, val = resolve(o, index, definitions)
            data = child.body(ro)
            count = struct.unpack_from("<Q", o.body(s), pos+8)[0]
            require(typ == 1 and val == extra == 0 and child.secs[ro][0].startswith(".rodata.")
                    and not child.rela(ro) and dynamic[parent+pos][:2] == (8, ""), "child binding")
            a = dynamic[parent+pos][2]
            n = len(data)
            require(node.section(a) == node.section(a+n-1) == ".rodata" and a not in result
                    and data == node.read(a, n) and data in source, "three-way comparison")
            table, part = source[data]
            width = n//count
            require(width in (1, 2, 3, 4) and count*width == n, "element count")
            rec = dict(va=hex(a), name=table, part=part, bytes=n, elements=count, width=width,
                       lea=hex(lea.address), instruction=lea.bytes.hex(), field=off,
                       descriptor=hex(parent), slot=pos, sha256=digest(data))
            result[a] = rec, data
    require(code[end:] == raw[end:] and len(result) == 15
            and len({r["descriptor"] for r, _ in result.values()}) == 8, "complete references")
    return node, result


def main(out, write):
    node, result = analyze(out)
    rows, records, compiled = [], [], bytearray()
    for a, (record, data) in sorted(result.items()):
        require(a == 0x624a10+len(compiled), "gap or overlap")
        h, n = digest(data), len(data)
        records.append(record)
        print(hex(a), record["name"], record["part"], record["elements"], "x", record["width"], h, flush=True)
        require(data != node.read(a-1, n) and data != node.read(a+1, n), "shift control")
        for off in (0, n//2, n-1):
            bad = bytearray(data)
            bad[off] ^= 1
            require(bp.compare_data(bad, data, [], {}, a)["raw_difference_offsets"] == [off],
                    "bit control")
        rows.append(dict(id=f"node115-icu-data-{a:x}", target="node115", component="foundation",
                         dependency="vendored-crates", section=".rodata", address=a, size=n,
                         target_body_sha256=h, source_kind="rustc 1.95.0 URL probe ICU data 1.5.1",
                         label=record["name"]+" "+str(record["part"]),
                         boundary_basis="Complete ICU input, parser LEA and descriptor child",
                         evidence=REPORT, relocations=None,
                         source=dict(path=SOURCE, encoding="binary", offset=len(compiled),
                                     length=n, body_sha256=h)))
        compiled.extend(data)
    require(len(compiled) == 114213, "total size")
    print(scan.SHA256, "node #115", flush=True)
    print(len(rows), "sections,", len(compiled), "bytes", flush=True)
    print(digest(compiled), "compiled.bin", flush=True)
    report = (json.dumps(dict(target_sha256=scan.SHA256, sections=records,
                              consumer=hex(F)), indent=2)+"\n").encode()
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
