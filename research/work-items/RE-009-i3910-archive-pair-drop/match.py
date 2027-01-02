#!/usr/bin/env python3
"""RE-009 #3910: relocation-qualified comparison of #115 0x26b51d0 with the rebuilt (u64, CheckedArchiveRow) drop glue.

Static only: the target is read as bytes, never loaded or run.

    python3 -B match.py --elf <rebuilt ELF linked with --emit-relocs> [--record]   # extract, then replay
    python3 -B match.py                                                           # replay records.json

Every byte that differs must lie in a four-byte field the rebuilt ELF's .rela.text names. Each field's
target destination (GOT slots resolved through the #115 .rela.dyn RELATIVE addend) must be the
callee the BINDINGS table names, and the rebuilt relocation symbol must carry the matching token.
"""
import argparse
import hashlib
import io
import json
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE = ROOT / "artifacts/node/115/hl-node"
START, END = 0x26B51D0, 0x26B5488
TOKEN = "drop_in_place$LT$$LP$u64$C$node115_archive_block..EvmArchiveBlock$LT$node115_archive_block..checked..CheckedBlock"
# target destination -> (rebuilt relocation symbol token, meaning)
BINDINGS = {
    0x26AC2D0: ("block..BlockBody$LT$", "drop BlockBody<EthereumTxEnvelope<TxEip4844>> (row +0x330)"),
    0x2310540: ("drop_in_place$LT$node115_archive_block..wire..ReceiptWire$GT$", "drop ReceiptWire"),
    0x2327E80: ("Vec$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop", "<Vec<SystemTxWire> as Drop>::drop"),
    0x24812E0: ("IntoIter$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop",
                "<btree_map::IntoIter<Address, UniqueMap<..>> as Drop>::drop"),
    0x24AF750: ("drop_in_place$LT$$u5b$$LP$alloy_primitives..bits..address..Address$C$node115_archive_block..wire..UniqueMap",
                "drop [(Address, UniqueMap<ReadPrecompileInput, ReadPrecompileResult>)]"),
    0x26B3210: ("drop_in_place$LT$alloc..vec..Vec$LT$node115_archive_block..wire..ReceiptWire$GT$$GT$", "drop Vec<ReceiptWire>"),
    0x26B5BA0: ("drop_in_place$LT$alloc..vec..Vec$LT$node115_archive_block..wire..SystemTxWire$GT$$GT$",
                "drop Vec<SystemTxWire>"),
    0x26AD4F0: ("drop_in_place$LT$node115_archive_block..wire..UniqueMap$LT$alloy_primitives..bits..address..Address",
                "drop UniqueMap<Address, UniqueMap<..>> (L1Map)"),
    0x63F0A50: ("_Unwind_Resume", "_Unwind_Resume PLT"),
    0x635DE30: ("sdallocx", "jemalloc sdallocx through .got 0x64df4a0"),
    0x1680CAB: ("panic_in_cleanup", "core::panicking::panic_in_cleanup through .got 0x64df4c0"),
}
GOT_TYPES = (9, 41, 42)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def dest(body, start, offset):
    return start + offset + 4 + struct.unpack_from("<i", body, offset)[0]


class Image:
    def __init__(self, data):
        self.data = data
        self.elf = ELFFile(io.BytesIO(data))
        self.loads = [p for p in self.elf.iter_segments() if p["p_type"] == "PT_LOAD"]
        dyn = self.elf.get_section_by_name(".rela.dyn").data()
        self.got = {p: v for p, k, v in struct.iter_unpack("<QQq", dyn) if k == 8}

    def read(self, va, size):
        for p in self.loads:
            i = va - p["p_vaddr"]
            if 0 <= i <= p["p_filesz"] - size:
                return self.data[p["p_offset"] + i:p["p_offset"] + i + size]
        raise ValueError(f"unmapped {va:#x}")


def target():
    data = NODE.read_bytes()
    require(sha(data) == SHA, "wrong target")
    node = Image(data)
    starts = {r["start"]: r["end"] for r in eh_frame_records(data)[1]}
    require(starts.get(START) == END, "FDE extent")
    node.fde_starts = starts
    return node


def check(node, row, body):
    """Re-derive the comparison from the record and both bodies."""
    actual = node.read(START, END - START)
    require(sha(actual) == row["target_body_sha256"] and sha(body) == row["source_body_sha256"], "body digest")
    result = compare(body, actual, row["relocations"])
    require(result["relocation_qualified"], "difference outside relocation fields")
    for f in row["relocations"]:
        operand = dest(actual, START, f["offset"])
        resolved = node.got[operand] if f["type"] in GOT_TYPES else operand
        require(operand == f["target_operand"] and resolved == f["target_destination"], "target operand")
        token, _ = BINDINGS[resolved]
        require(token in f["symbol"], f"symbol {f['symbol']} for {resolved:#x}")
        require(dest(body, row["source_va"], f["offset"]) == f["source_operand"], "source operand")
        if resolved not in (0x63F0A50, 0x635DE30, 0x1680CAB):
            require(resolved in node.fde_starts, f"callee {resolved:#x} is not an FDE start")
    return result


def extract(node, path):
    src = Image(path.read_bytes())
    symtab = src.elf.get_section_by_name(".symtab")
    found = [s for s in symtab.iter_symbols() if s["st_info"]["type"] == "STT_FUNC" and TOKEN in s.name
             and s["st_size"] == END - START]
    require(found, "no rebuilt pair glue of the target size")
    bodies = {src.read(s["st_value"], END - START) for s in found}
    sym = min(found, key=lambda s: s["st_value"])
    a = sym["st_value"]
    body = src.read(a, END - START)
    rels = sorted((r for r in src.elf.get_section_by_name(".rela.text").iter_relocations()
                   if a <= r["r_offset"] < a + END - START), key=lambda r: r["r_offset"])
    actual = node.read(START, END - START)
    funcs = {s["st_value"]: s.name for s in symtab.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"}
    links = []
    for r in rels:
        off = r["r_offset"] - a
        operand = dest(actual, START, off)
        resolved = node.got[operand] if r["r_info_type"] in GOT_TYPES else operand
        name = symtab.get_symbol(r["r_info_sym"]).name
        if not name:  # section-relative relocation: name the FUNC at the rebuilt destination
            require(r["r_info_type"] not in GOT_TYPES, "section-relative GOT relocation")
            name = funcs[dest(body, a, off)]
        links.append(dict(offset=off, type=r["r_info_type"], addend=r["r_addend"],
                          symbol=name,
                          source_operand=dest(body, a, off), target_operand=operand,
                          target_destination=resolved, meaning=BINDINGS.get(resolved, ("", "UNBOUND"))[1]))
    row = dict(start=START, end=END, source_va=a, source_offset=0, symbol=sym.name, copies=len(found),
               distinct_copy_bodies=len(bodies), target_body_sha256=sha(actual), source_body_sha256=sha(body),
               relocations=links)
    return dict(target_sha256=SHA, records=[row]), body


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--elf", type=Path)
    parser.add_argument("--record", action="store_true")
    args = parser.parse_args()
    node = target()
    report, artifact = HERE / "records.json", HERE / "rebuilt.hex"
    if args.elf:
        records, body = extract(node, args.elf)
        if args.record:
            report.write_text(json.dumps(records, indent=2) + "\n")
            artifact.write_text(body.hex() + "\n")
        require(records == json.loads(report.read_text()) and body == bytes.fromhex(artifact.read_text()),
                "build drift: rebuilt glue or relocations differ from records.json / rebuilt.hex")
    records = json.loads(report.read_text())
    require(records["target_sha256"] == SHA, "digest")
    row, = records["records"]
    result = check(node, row, bytes.fromhex(artifact.read_text()))
    bound = sorted({f["target_destination"] for f in row["relocations"]})
    print(f"{START:#x} {result['bytes']} B: raw equal {result['raw_equal_bytes']}, relocation bytes "
          f"{result['relocation_bytes']}, non-relocation differences {len(result['non_relocation_difference_offsets'])}; "
          f"{len(row['relocations'])} fields bound to {len(bound)} destinations: {', '.join(hex(b) for b in bound)}")


if __name__ == "__main__":
    main()
