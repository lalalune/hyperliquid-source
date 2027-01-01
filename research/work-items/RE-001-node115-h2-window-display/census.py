"""Resolve h2 Window formatting through seven #115 tracing sites."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WINDOW_PREFIX = "node115-h2-window-display-"
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-json-l1map-pair-seq")]
from compare import Target, SHA, require
from byte_progress import compare
import unwind_compare_115 as unwind

H2 = HERE.parent / "RE-002-i3929-h2-tracing-log-census"
CALLERS = {0x1783270, 0x17a3770, 0x17a3d00, 0x17a53c0, 0x17a5590, 0x17a5760, 0x17a5930}
ENTRY = 0x17a6b40
DISPLAY = 0x1688c00
FMT = "_ZN79_$LT$h2..proto..streams..flow_control..Window$u20$as$u20$core..fmt..Display$GT$3fmt17h"
CORE = "_RNvXs9_NtNtNtCsgEmfK2I1SDS_4core3fmt3num3implNtB9_7Display3fmt"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def slot(raw, va, at):
    return va + at + 4 + struct.unpack_from("<i", raw, at)[0]


def observe(directory, t, image):
    rows = {r["source_symbol"]: r for r in json.loads((H2/"census.json").read_bytes())["records"]
            if r["start"] in CALLERS}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    callers, methods = [], []
    for path in sorted((directory/"release/deps").glob("hl_h2_probe-*.h2-*.rcgu.o.rcgu.o")):
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            symbols = elf.get_section_by_name(".symtab")
            for s in symbols.iter_symbols():
                if not s["st_size"] or (s.name not in rows and not s.name.startswith(FMT)):
                    continue
                sc = s["st_shndx"]
                section = elf.get_section(sc)
                code = section.data()
                require(s["st_info"]["type"] == "STT_FUNC" and s["st_value"] == 0
                        and s["st_size"] == len(code), "extent")
                rels = elf.get_section_by_name(".rela"+section.name)
                fields = [(r["r_offset"], r["r_info_type"], r["r_addend"],
                           symbols.get_symbol(r["r_info_sym"]).name) for r in rels.iter_relocations()]
                if s.name.startswith(FMT):
                    require(fields == [(2, 9, -4, CORE)], "signed display")
                    frame = unwind.Object(path.read_bytes()).frame(sc, 0)
                    methods.append((code, s.name, frame))
                    continue
                row = rows[s.name]
                a = row["start"]
                raw = t.read(a, len(code))
                require(row["end"] == t.fde[a] == a+len(code)
                        and sha(code) == row["source_body_sha256"]
                        and sha(raw) == row["target_body_sha256"]
                        and compare(code, raw, row["relocations"])["relocation_qualified"], "caller")
                (at, kind, add, symbol), = [f for f in fields if f[3].startswith(FMT)]
                require((kind, add) == (9, -4) and slot(raw, a, at) == 0x64e2440, "caller slot")
                ins, = [op for op in md.disasm(raw, a) if op.address == a+at-3]
                require(ins.mnemonic == "mov" and ins.size == 7 and "rip" in ins.op_str, "GOT load")
                callers.append(dict(start=a, end=t.fde[a], source=s.name, offset=at, site=ins.address,
                                    load=ins.bytes.hex(), kind=kind, addend=add, symbol=symbol,
                                    target_sha256=sha(raw), source_sha256=sha(code)))
    code, name, frame = methods[0]
    require(len(methods) == 1 and len(callers) == len(CALLERS)
            and {r["start"] for r in callers} == CALLERS and all(r["symbol"] == name for r in callers),
            "incoming symbols")
    require(t.rela[0x64e2440] == (8, 0, ENTRY) and t.fde[ENTRY] == ENTRY+6, "entry")
    raw = t.read(ENTRY, 6)
    masks = [dict(offset=2, width=4, kind=9, addend=-4)]
    metrics = compare(code, raw, masks)
    require(raw[:2] == b"\xff\x25" and len(code) == 6 and metrics["relocation_qualified"]
            and slot(raw, ENTRY, 2) == 0x64e02e0 and t.rela[0x64e02e0] == (8, 0, DISPLAY), "tail")
    target = image.frame(ENTRY)
    require(unwind.cause(frame, target) == "equal" and target["lsda"] is None
            and unwind.cause(dict(frame, range=5), target) == "range", "frame")
    for i in range(6):
        bad = bytearray(raw)
        bad[i] ^= 1
        passed = compare(code, bad, masks)["relocation_qualified"]
        require(not passed if i < 2 else passed and slot(bad, ENTRY, 2) != 0x64e02e0, "mutation")
    return code, dict(start=ENTRY, end=ENTRY+6, target_body_sha256=sha(raw), target_hex=raw.hex(),
                      source_symbol=name, source_offset=0, source_body_sha256=sha(code), comparison=metrics,
                      relocations=masks, incoming_slot=0x64e2440, outgoing_slot=0x64e02e0,
                      destination=DISPLAY, callee=CORE, callers=sorted(callers, key=lambda r: r["start"]),
                      cie=target["cie"].hex(), cfa=target["cfa"].hex(), object_cfa=frame["cfa"].hex())


def build_delta(records, bodies_sha, census_sha):
    r, = records
    src = (HERE/"bodies.bin").relative_to(ROOT).as_posix()
    ev = (HERE/"census.json").relative_to(ROOT).as_posix()
    require(r["start"] == ENTRY and r["comparison"]["relocation_qualified"], "record")
    if bodies_sha != r["target_body_sha256"]:
        raise ValueError("body hash mismatch")
    w = dict(id=WINDOW_PREFIX+"17a6b40", target="node115", component="foundation",
             dependency="vendored-crates", source_kind="published-crate rebuild",
             label="h2 0.3.26 flow_control::Window as Display (0x17a6b40)",
             boundary_basis="Entire .text FDE, STT_FUNC, CFI and seven matched caller relocations",
             start=ENTRY, end=ENTRY+6, target_body_sha256=r["target_body_sha256"], evidence=ev,
             source=dict(path=src, encoding="binary", offset=0, length=6, body_sha256=bodies_sha),
             relocations=dict(path=ev, pointer=["records", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={src: bodies_sha, ev: census_sha})


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("first", type=Path)
    ap.add_argument("second", type=Path)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    require(not args.first.samefile(args.second), "independent builds")
    t = Target()
    image = unwind.Image(t.b, unwind.TARGET_NAMES)
    body, record = observe(args.first, t, image)
    require((body, record) == observe(args.second, t, image), "two builds")
    shard = ROOT/"research/byte-windows/dep-rust-core-01.json"
    w, = [row for row in json.loads(shard.read_bytes())["windows"] if row["start"] == DISPLAY]
    src = w["source"]
    helper = (ROOT/src["path"]).read_bytes()[src["offset"]:][:src["length"]]
    require(CORE in w["label"] and w["end"] == t.fde[DISPLAY] == DISPLAY+len(helper)
            and helper == t.read(DISPLAY, len(helper)) and sha(helper) == src["body_sha256"], "helper")
    doc = dict(target_sha256=SHA, records=[record], helper_sha256=sha(helper))
    print("node115", SHA, "two builds identical")
    for name, data in [("bodies.bin", body), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, name)
        print(name, sha(data))
    print(hex(ENTRY), body.hex(), record["target_hex"], record["comparison"])
    print("callee", hex(DISPLAY), len(helper), "raw equal")
    for r in record["callers"]:
        print(hex(r["start"]), hex(r["site"]), r["load"])
