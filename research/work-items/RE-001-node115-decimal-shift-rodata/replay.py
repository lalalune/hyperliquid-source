"""Identify the DecimalSeq thresholds by PC32 xrefs and integer powers."""
import argparse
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
SHARD = "research/data-windows/dep-rust-core-decimal-shift.json"
REPORT = (HERE / "records.json").relative_to(ROOT).as_posix()
SOURCE = (HERE / "compiled.bin").relative_to(ROOT).as_posix()


def generate():
    offsets = [0]
    digits = bytearray()
    for shift in range(1, 61):
        offsets.append((len(str(2**shift)) << 11) | len(digits))
        digits.extend(map(int, str(5**shift)))
    require(len(digits) == 1308, "end index")
    offsets.extend([len(digits)] * 4)
    for i in range(64):
        start, end = offsets[i] & 2047, offsets[i+1] & 2047
        require(0 <= start <= end <= len(digits) and ((start < end) == (1 <= i <= 60)),
                "six-bit shift bounds")
    return struct.pack("<65H", *offsets), bytes(digits)


def main(write):
    node = scan.Node()
    f, n = 0x167e4a0, 563
    raw = node.read(f, n)
    frames = [r for r in fde_extents(node.data)[1] if r["start"] == f]
    require(len(frames) == 1 and frames[0]["end"] == f+n, "ThinLTO extent")
    row, = (r for r in bp.load_registry(ROOT, "research/byte-windows.json")["windows"]
            if r["start"] == f and r["target"] == "node115")
    require(row["dependency"] == "rust-core" and row["end"] == f+n
            and row["target_body_sha256"] == digest(raw), "registered consumer")
    home = HERE.with_name("RE-002-node115-thinlto-std-vendor-census")
    r = json.loads((home / "census.json").read_bytes())["records"][119]
    body = (home / "bodies.bin").read_bytes()[r["source_offset"]:r["source_offset"]+n]
    require(r["start"] == f and r["end"] == f+n and r["symbol"].endswith("DecimalSeq10left_shift")
            and digest(body) == r["source_body_sha256"], "census")
    mask = set()
    for field in r["relocations"]:
        off = field["offset"]
        require(field["width"] == 4 and field["kind"] in (2, 9) and field["addend"] == -4
                and body[off:off+4] == bytes(4), "ThinLTO field")
        mask.update(range(off, off+4))
    require(len(mask) == 32 and all(i in mask or x == y for i, (x, y) in
            enumerate(zip(body, raw, strict=True))), "compiled consumer")
    lib = subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir"], text=True)
    archive, = Path(lib.strip()).glob("libcore-*.rlib")
    require(digest(archive.read_bytes()) == ARCHIVE, "libcore hash")
    (obj, sec), = ((o, s[3]) for o in objects.load([archive]) for _, s in o.funcs
                   if s[0] == r["symbol"] and not s[4])
    short = obj.body(sec)
    require(len(short) == 560 and short[:136] == body[:136] and short[136] != body[136],
            "common prefix boundary")
    print("ThinLTO", digest(body), "563 B, 531 fixed, 8 fields", flush=True)
    print("rlib", digest(short), "560 B, first difference at +136", flush=True)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    insns = {i.address: i for i in cs.disasm(raw, f)}
    rows, records, compiled = [], [], bytearray()
    for j, (expected, (off, kind, sym, add)) in enumerate(zip(generate(), obj.rela(sec)[:2], strict=True)):
        _, _, _, ro, val, _ = obj.syms[sym]
        name = obj.secs[ro][0]
        require((off, kind, val, add) == ((34, 94)[j], 2, 0, -4)
                and name.startswith(".rodata.") and not obj.rela(ro)
                and r["relocations"][j]["offset"] == off and r["relocations"][j]["kind"] == 2,
                "PC32 section")
        i = insns[f+off-3]
        require(i.mnemonic == "lea" and i.size == 7 and i.disp_offset == 3 and i.disp_size == 4
                and i.operands[1].mem.base == capstone.x86.X86_REG_RIP, "RIP load")
        a = f + off + i.disp - add
        data = obj.body(ro)
        h, n = digest(data), len(data)
        require(a == (0x46f332, 0x46f3b4)[j] and node.section(a) == node.section(a+n-1) == ".rodata"
                and expected == data == node.read(a, n), "three-way comparison")
        print(hex(i.address), i.bytes.hex(), hex(a), n, h, flush=True)
        records.append(dict(address=hex(a), size=n, source=name, sha256=h, consumer=hex(f),
                            lea=hex(i.address), instruction=i.bytes.hex(), offset=off, addend=add))
        require(data != node.read(a-1, n) and data != node.read(a+1, n), "shift control")
        for off in (0, n//2, n-1):
            bad = bytearray(data)
            bad[off] ^= 1
            require(bp.compare_data(bad, data, [], {}, a)["raw_difference_offsets"] == [off],
                    "bit control")
        rows.append(dict(id=f"node115-rust-core-decimal-{a:x}", target="node115", component="foundation",
                         dependency="rust-core", section=".rodata", address=a, size=n,
                         target_body_sha256=h, source_kind="rustc 1.95.0 sysroot libcore",
                         label="DecimalSeq left_shift " + ("digits" if j else "offsets"),
                         boundary_basis="Complete relocation-free input section and PC32 xref",
                         evidence=REPORT, relocations=None,
                         source=dict(path=SOURCE, encoding="binary", offset=len(compiled),
                                     length=n, body_sha256=h)))
        compiled.extend(data)
    print(scan.SHA256, "node #115", flush=True)
    print(len(rows), "sections,", len(compiled), "bytes", flush=True)
    print(digest(compiled), "compiled.bin", flush=True)
    report = (json.dumps(dict(target_sha256=scan.SHA256, archive_sha256=ARCHIVE, sections=records,
                              consumer_sha256=digest(body), rlib_code_sha256=digest(short)), indent=2)+"\n").encode()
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
