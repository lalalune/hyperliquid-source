#!/usr/bin/env python3
"""RE-009 #3910: relocation-qualified comparison of #115 0x18a49a0 and 0x2781840 with the rebuilt CheckedArchiveRow drop glue.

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
TOKEN = "drop_in_place$LT$node115_archive_block..EvmArchiveBlock$LT$node115_archive_block..checked..CheckedBlock"
SIZE = 0x2B8
SHARED = {
    0x2310540: ("drop_in_place$LT$node115_archive_block..wire..ReceiptWire$GT$", "drop ReceiptWire (receipts loop, row +0x378)"),
    0x2327E80: ("Vec$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop", "<Vec<SystemTxWire> as Drop>::drop (row +0x390)"),
    0x24812E0: ("IntoIter$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop",
                "<btree_map::IntoIter<Address, UniqueMap<..>> as Drop>::drop"),
    0x24AF750: ("drop_in_place$LT$$u5b$$LP$alloy_primitives..bits..address..Address$C$node115_archive_block..wire..UniqueMap",
                "drop [(Address, UniqueMap<ReadPrecompileInput, ReadPrecompileResult>)]"),
    0x63F0A50: ("_Unwind_Resume", "_Unwind_Resume PLT"),
    0x635DE30: ("sdallocx", "jemalloc sdallocx through .got"),
    0x1680CAB: ("panic_in_cleanup", "core::panicking::panic_in_cleanup through .got"),
}
EXTERNAL = (0x63F0A50, 0x635DE30, 0x1680CAB)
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


LOCAL = {
    0x18A49A0: {
        0x188F050: ("block..BlockBody$LT$", "drop BlockBody<EthereumTxEnvelope<TxEip4844>> (row +0x330)"),
        0x18A4F00: ("drop_in_place$LT$alloc..vec..Vec$LT$node115_archive_block..wire..ReceiptWire$GT$$GT$",
                    "drop Vec<ReceiptWire> (unwind path)"),
        0x18A86D0: ("drop_in_place$LT$alloc..vec..Vec$LT$node115_archive_block..wire..SystemTxWire$GT$$GT$",
                    "drop Vec<SystemTxWire> (unwind path)"),
        0x1896930: ("drop_in_place$LT$node115_archive_block..wire..UniqueMap$LT$alloy_primitives..bits..address..Address",
                    "drop UniqueMap<Address, UniqueMap<..>> (unwind path)"),
    },
    0x2781840: {
        0x277AEF0: ("block..BlockBody$LT$", "drop BlockBody<EthereumTxEnvelope<TxEip4844>> (row +0x330)"),
        0x2781B80: ("drop_in_place$LT$alloc..vec..Vec$LT$node115_archive_block..wire..ReceiptWire$GT$$GT$",
                    "drop Vec<ReceiptWire> (unwind path)"),
        0x27839F0: ("drop_in_place$LT$alloc..vec..Vec$LT$node115_archive_block..wire..SystemTxWire$GT$$GT$",
                    "drop Vec<SystemTxWire> (unwind path)"),
        0x277CEA0: ("drop_in_place$LT$node115_archive_block..wire..UniqueMap$LT$alloy_primitives..bits..address..Address",
                    "drop UniqueMap<Address, UniqueMap<..>> (unwind path)"),
    },
}
ENDS = {0x18A49A0: 0x18A4C58, 0x2781840: 0x2781AF8}


def bindings(start):
    table = dict(SHARED)
    table.update(LOCAL[start])
    return table


def target():
    data = NODE.read_bytes()
    require(sha(data) == SHA, "wrong target")
    node = Image(data)
    starts = {r["start"]: r["end"] for r in eh_frame_records(data)[1]}
    for start, end in ENDS.items():
        require(starts.get(start) == end and end - start == SIZE, f"FDE extent {start:#x}")
    node.fde_starts = starts
    return node


def check(node, row, body):
    """Re-derive the comparison from the record and both bodies."""
    start, end = row["start"], row["end"]
    require(ENDS[start] == end, "extent")
    table = bindings(start)
    actual = node.read(start, end - start)
    require(sha(actual) == row["target_body_sha256"] and sha(body) == row["source_body_sha256"], "body digest")
    result = compare(body, actual, row["relocations"])
    require(result["relocation_qualified"], "difference outside relocation fields")
    for f in row["relocations"]:
        operand = dest(actual, start, f["offset"])
        resolved = node.got[operand] if f["type"] in GOT_TYPES else operand
        require(operand == f["target_operand"] and resolved == f["target_destination"], "target operand")
        token, _ = table[resolved]
        require(token in f["symbol"], f"symbol {f['symbol']} for {resolved:#x}")
        require(dest(body, row["source_va"], f["offset"]) == f["source_operand"], "source operand")
        if resolved not in EXTERNAL:
            require(resolved in node.fde_starts, f"callee {resolved:#x} is not an FDE start")
    return result


def links_for(node, src, symtab, funcs, a, body, start):
    table = bindings(start)
    rels = sorted((r for r in src.elf.get_section_by_name(".rela.text").iter_relocations()
                   if a <= r["r_offset"] < a + SIZE), key=lambda r: r["r_offset"])
    actual = node.read(start, SIZE)
    links = []
    for r in rels:
        off = r["r_offset"] - a
        operand = dest(actual, start, off)
        resolved = node.got[operand] if r["r_info_type"] in GOT_TYPES else operand
        name = symtab.get_symbol(r["r_info_sym"]).name
        if not name:  # section-relative relocation: name the FUNC at the rebuilt destination
            require(r["r_info_type"] not in GOT_TYPES, "section-relative GOT relocation")
            name = funcs[dest(body, a, off)]
        links.append(dict(offset=off, type=r["r_info_type"], addend=r["r_addend"],
                          symbol=name,
                          source_operand=dest(body, a, off), target_operand=operand,
                          target_destination=resolved, meaning=table.get(resolved, ("", "UNBOUND"))[1]))
    return links, actual


def extract(node, path):
    src = Image(path.read_bytes())
    symtab = src.elf.get_section_by_name(".symtab")
    found = sorted((s for s in symtab.iter_symbols() if s["st_info"]["type"] == "STT_FUNC" and TOKEN in s.name
                    and s["st_size"] == SIZE), key=lambda s: s["st_value"])
    require(found, "no rebuilt row glue of the target size")
    funcs = {s["st_value"]: s.name for s in symtab.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"}
    rows, bodies = [], []
    for start, end in ENDS.items():
        chosen = None
        for sym in found:
            a = sym["st_value"]
            body = src.read(a, SIZE)
            links, actual = links_for(node, src, symtab, funcs, a, body, start)
            if compare(body, actual, links)["relocation_qualified"]:
                chosen = (sym, body, links, actual)
                break
        require(chosen, f"no rebuilt copy qualifies for {start:#x}")
        sym, body, links, actual = chosen
        rows.append(dict(start=start, end=end, source_va=sym["st_value"], source_offset=len(bodies) * SIZE,
                         symbol=sym.name, copies=len(found),
                         distinct_copy_bodies=len({src.read(s["st_value"], SIZE) for s in found}),
                         target_body_sha256=sha(actual), source_body_sha256=sha(body), relocations=links))
        bodies.append(body)
    return dict(target_sha256=SHA, records=rows), bodies


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--elf", type=Path)
    parser.add_argument("--record", action="store_true")
    args = parser.parse_args()
    node = target()
    report, artifact = HERE / "records.json", HERE / "rebuilt.hex"
    if args.elf:
        records, bodies = extract(node, args.elf)
        text = "".join(b.hex() + "\n" for b in bodies)
        if args.record:
            report.write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
            artifact.write_text(text, encoding="utf-8")
        require(records == json.loads(report.read_text(encoding="utf-8")) and text == artifact.read_text(encoding="utf-8"),
                "build drift: rebuilt glue or relocations differ from records.json / rebuilt.hex")
    records = json.loads(report.read_text(encoding="utf-8"))
    require(records["target_sha256"] == SHA, "digest")
    hexes = artifact.read_text(encoding="utf-8").split()
    require(len(hexes) == len(records["records"]) == len(ENDS), "record count")
    for row, h in zip(records["records"], hexes):
        result = check(node, row, bytes.fromhex(h))
        bound = sorted({f["target_destination"] for f in row["relocations"]})
        print(f"{row['start']:#x} {result['bytes']} B: raw equal {result['raw_equal_bytes']}, relocation bytes "
              f"{result['relocation_bytes']}, non-relocation differences {len(result['non_relocation_difference_offsets'])}; "
              f"{len(row['relocations'])} fields bound to {len(bound)} destinations: {', '.join(hex(b) for b in bound)}")


if __name__ == "__main__":
    main()
