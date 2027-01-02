"""RE-009 #3910. Compare storage capture result cleanup and its recursive row."""
import argparse
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "hub_elf", ROOT / "research/work-items/RE-009-i3910-b-hub-owners/verify.py")
elf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(elf)
require = elf.require
NODE, ROW = 0x4E51AA0, 0x5B26420
FREE = (9, "_rjem_sdallocx", 0x64DF4A0, 0x635DE30)
CHILD = (4, "ReductionRow", ROW, ROW)
FIELDS = {
    0x3E: CHILD, 0x6D: FREE, 0x9E: CHILD, 0xBF: FREE,
    0xC7: (4, "_Unwind_Resume", elf.UNWIND, elf.UNWIND),
    0xCD: (9, "panic_in_cleanup", 0x64DF4C0, 0x1680CAB),
}


def callers(node):
    def direct(site, expected):
        call = node.read(site, 5)
        require(call[0] == 0xe8 and elf.dest(call, site, 1) == expected, "caller")

    for site in [0x4E34964, 0x4E35324]:
        direct(site, 0x54423C0)
        require(node.read(site + 5, 4) == bytes.fromhex("3c047562"), "dispatch status")
        reduce = node.read(site + 0x35, 6)
        require(reduce[:2] == b"\xff\x15" and
                elf.dest(reduce, site + 0x35, 2) == 0x64DF500 and
                node.got[0x64DF500] == 0x141A250, "reducer")
        require(node.read(site + 0x6b, 33).hex() ==
                "660f57c0660f29842490000000660f29842480000000c68424a00000000041b501",
                "zero leaf and retained input")
        for offset in (0x2c1, 0x364):
            require(node.read(site + offset - 10, 10).hex() == "4584ed740a488d7c2418",
                    "conditional input cleanup")
            direct(site + offset, 0x4E51090)
        direct(site + 0x355, NODE)
        require(node.read(site + 0x34d, 8).hex() == "488dbc2480000000", "result slot")


def check(node, record, source, target, row_va):
    va = record["start"]
    require(va in (NODE, ROW) and node.ends[va] == record["end"] == va + 209, "FDE")
    require(len(source) == 209, "FUNC size")
    diff = elf.differences(source, target, FIELDS)
    for field, (off, (kind, token, operand, addr)) in zip(
            record["relocations"], FIELDS.items(), strict=True):
        require((field["offset"], field["type"], field["addend"]) == (off, kind, -4)
                and token in field["symbol"], "wrong relocation")
        require(elf.dest(target, va, off) == operand == field["target_operand"], "target field")
        require((node.got[operand] if kind == 9 else operand) == addr ==
                field["target_destination"], "target binding")
        src_op = elf.dest(source, record["source_va"], off)
        require(src_op == field["source_operand"], "linked field")
        if addr == ROW:
            require(src_op == row_va == field["source_destination"], "row recursion")
        if addr == elf.UNWIND:
            node.unwind(addr)
    return diff


def compare(node, path):
    src = elf.Image(path.read_bytes())
    syms = src.elf.get_section_by_name(".symtab")
    rels = list(src.elf.get_section_by_name(".rela.text").iter_relocations())
    selected = []
    for token in ("ReductionNode", "ReductionRow"):
        symbol, = [s for s in syms.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"
                   and "drop_in_place" in s.name and "abci_hash.." + token in s.name
                   and s["st_size"] == 209]
        selected.append(symbol)
    records, rebuilt = [], bytearray()
    for symbol, start in zip(selected, (NODE, ROW), strict=True):
        a = symbol["st_value"]
        data = src.read(a, 209)
        target = node.read(start, 209)
        fields = []
        for r in rels:
            off = r["r_offset"] - a
            if not 0 <= off < 209:
                continue
            sym = syms.get_symbol(r["r_info_sym"])
            kind, _, operand, addr = FIELDS[off]
            direct = elf.dest(data, a, off)
            linked = src.got[direct] if kind == 9 else direct
            if addr == elf.UNWIND:
                src.unwind(linked)
            else:
                require(linked == sym["st_value"], "source symbol")
            if kind == 9:
                n = node.ends[addr] - addr
                require(n == sym["st_size"], "helper size")
                offsets = [h["r_offset"] - linked for h in rels
                           if linked <= h["r_offset"] < linked + n]
                elf.differences(src.read(linked, n), node.read(addr, n), offsets)
            fields.append(dict(offset=off, type=r["r_info_type"], addend=r["r_addend"],
                               symbol=sym.name, source_operand=direct, source_destination=linked,
                               target_operand=operand, target_destination=addr))
        row = dict(start=start, end=start + 209, source_offset=len(rebuilt), source_va=a,
                   source_body_sha256=elf.sha(data), target_body_sha256=elf.sha(target),
                   symbol=symbol.name, relocations=fields)
        diff = check(node, row, data, target, selected[1]["st_value"])
        row.update(raw_difference_offsets=diff, raw_equal_bytes=209-len(diff))
        records.append(row)
        rebuilt.extend(data)
    return dict(target_sha256=elf.SHA, records=records), bytes(rebuilt)


def replay(node, report, data):
    callers(node)
    require(report["target_sha256"] == elf.SHA and len(data) == 418, "scope")
    for row, start, offset in zip(report["records"], (NODE, ROW), (0, 209), strict=True):
        require(start == row["start"] and offset == row["source_offset"], "identity")
        source = data[offset:offset+209]
        target = node.read(start, 209)
        diff = check(node, row, source, target, report["records"][1]["source_va"])
        require(row["raw_difference_offsets"] == diff and row["raw_equal_bytes"] == 209-len(diff)
                and row["source_body_sha256"] == elf.sha(source)
                and row["target_body_sha256"] == elf.sha(target), "comparison")
        print(f"{start:#x} {209-len(diff)}/209 raw, six bindings, 185/185 outside RELA",
              "uncredited result" if start == NODE else "callee only")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--elf", type=Path)
    parser.add_argument("--record", action="store_true")
    args = parser.parse_args()
    node = elf.target()
    callers(node)
    records, bodies = HERE / "records.json", HERE / "rebuilt.hex"
    if args.elf:
        report, data = compare(node, args.elf)
        if args.record:
            records.write_text(json.dumps(report, indent=2) + "\n")
            bodies.write_text(data.hex() + "\n")
        require(report == json.loads(records.read_text()) and data == bytes.fromhex(bodies.read_text()),
                "build changed")
    replay(node, json.loads(records.read_text()), bytes.fromhex(bodies.read_text()))
