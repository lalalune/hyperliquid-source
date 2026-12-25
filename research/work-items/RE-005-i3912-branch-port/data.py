#!/usr/bin/env python3
"""Data objects that the ported #3912 bodies read and that no other shard held.

A jump-table cell is compiled label + function address - table address. A constant is the compiled
section or the compiled bytes recorded by the ported packet. Only the addresses come from node #115:
the displacement of the placed instruction names the object.

  data.py --check   recompute and compare with the stored files (default)
  data.py --write   store data.bin and data.json
"""
import json
import struct
import sys

import place
from place import HERE, ROOT, digest, require

ITEMS = ROOT / "research/work-items"


class Object:
    """Sections, symbols and RELA lists of one ELF64 relocatable object."""

    def __init__(self, raw):
        require(raw[:6] == b"\x7fELF\x02\x01" and raw[16] == 1, "not an ELF64 relocatable object")
        self.raw = raw
        table, = struct.unpack_from("<Q", raw, 40)
        size, count, names = struct.unpack_from("<HHH", raw, 58)
        self.rows = [struct.unpack_from("<IIQQQQIIQQ", raw, table + i * size) for i in range(count)]
        self.names = [self.text(self.rows[names][4] + r[0]) for r in self.rows]
        symbols, = [r for r in self.rows if r[1] == 2]
        strings = self.rows[symbols[6]][4]
        self.symbols = []
        for at in range(symbols[4], symbols[4] + symbols[5], 24):
            name, info, _, section, value, length = struct.unpack_from("<IBBHQQ", raw, at)
            self.symbols.append((self.text(strings + name), info & 15, section, value, length))

    def text(self, at):
        return self.raw[at:self.raw.index(b"\0", at)].decode()

    def data(self, index):
        row = self.rows[index]
        return self.raw[row[4]:row[4] + row[5]]

    def fields(self, index):
        out = {}
        for row in self.rows:
            if row[1] == 4 and row[7] == index:
                for at in range(row[4], row[4] + row[5], 24):
                    offset, info, addend = struct.unpack_from("<QQq", self.raw, at)
                    out[offset] = (info & 0xffffffff, self.symbols[info >> 32], addend)
        return out

    def function(self, needle):
        found = [s for s in self.symbols if s[1] == 2 and needle in s[0]]
        require(len(found) == 1, f"{needle}: {len(found)} functions")
        return found[0]

    def referenced(self, function, offset):
        """Section index and offset that the PC32 field at one function offset names."""
        kind, symbol, addend = self.fields(function[2])[function[3] + offset]
        require(kind == 2, "not a PC32 data reference")
        return symbol[2], symbol[3] + addend + 4


def record(path, *keys):
    value = json.loads((ITEMS / path).read_text())
    for key in keys:
        value = value[key]
    return value


def table_cells(function, base, labels):
    return b"".join(struct.pack("<i", function + label - base) for label in labels)


def objects():
    """(address, kind, compiled source, reader, field offset, bytes)"""
    p = "RE-010-i3912-payload-link/object.json"
    rows = record(p, "table")
    require([r["offset"] for r in rows] == list(range(0, 368, 4)) and
            all(r["kind"] == 2 and r["symbol"] == ".text.dispatch" for r in rows), "payload table relocations")
    # R_X86_64_PC32 at cell i stores S + A - P. The table base cancels against 4 * i.
    labels = [r["addend"] - r["offset"] for r in rows]
    yield 0x79b120, "jump table", p, 0x36c3180, 0x39, table_cells(0x36c3180, 0x79b120, labels)

    p = "RE-005-i3912-envelope-neighbors/payload/envelope.elf.hex"
    obj = Object(bytes.fromhex((ITEMS / p).read_text()))
    function = obj.function("probe8envelope")
    section, at = obj.referenced(function, 0x35)
    cells = obj.fields(section)
    require(at == 0 and sorted(cells) == list(range(0, len(obj.data(section)), 4)) and
            all(k == 2 and s[2] == function[2] for k, s, _ in cells.values()), "envelope table relocations")
    labels = [cells[o][1][3] + cells[o][2] - o - function[3] for o in sorted(cells)]
    yield 0x79b570, "jump table", p, 0x36c5720, 0x35, table_cells(0x36c5720, 0x79b570, labels)

    p = "RE-005-i3912-outcome-json-visit/visit.json"
    first, second = [r[1] for r in record(p, "rows", "visitor", "refs") if r[0] == "table"]
    # Two tables share one compiled section. The first reference lists labels against the section start.
    cut = len(first) - len(second)
    require([v + 4 * cut for v in first[cut:]] == second, "outcome tables")
    yield (0x7cfa20, "jump table", p, 0x44bd910, 0x93, table_cells(0x44bd910, 0x7cfa20, first))

    p = "RE-005-i3912-vote-direct-json/comparison.json"
    yield (0x7d701c, "jump table", p, 0x46b9320, 0x22,
           table_cells(0x46b9320, 0x7d701c, record(p, "records", 0, "variant_offsets")))

    p = "RE-005-i3912-validator-vote-json-siblings/records.json"
    item = record(p, "records", 0, "linked_data", 0)
    require(item["offset"] == 0x3c, "vote table reference")
    yield 0x7d7b58, "jump table", p, 0x46d1dd0, 0x3c, table_cells(0x46d1dd0, 0x7d7b58, item["table"].values())

    for p, base, function in (("RE-005-i3912-hip3-local-clone/records.json", 0x91dfb4, 0x5201f30),
                              ("RE-005-i3912-clone-wire/records.json", 0x93def8, 0x5b58140)):
        cells, cursor = b"", base
        for table in record(p, "records", 0, "switches"):
            require(table["base"] == cursor, "split tables are adjacent")
            part = table_cells(function, cursor, [e - function for e in table["entries"]])
            cells, cursor = cells + part, cursor + len(part)
        yield base, "jump table", p, function, 0x1d, cells

    p = "RE-005-i3912-multi-array/writer.o"
    obj = Object((ITEMS / p).read_bytes())
    function = obj.function("multi_sig_hash_bytes")
    for address, offset in ((0x7bbe12, 0x2a6), (0x7bbe24, 0x308), (0x7bbe32, 0x3ec)):
        section, at = obj.referenced(function, offset)
        require(at == 0, "literal section start")
        yield address, "literal", p, 0x3d37e80, offset, obj.data(section)

    p = "RE-005-i3912-asset-neighbors/owners.json"
    constants = {f["offset"]: bytes.fromhex(f["constant"]) for f in record(p, "models", "parse", "fields")
                 if "constant" in f}
    for address, offset in ((0x7d2b95, 0x5d), (0x7d2ba2, 0x92), (0x458ff0, 0x2db)):
        yield address, "literal", p, 0x44b7020, offset, constants[offset]

    p = "RE-005-i3912-592-neighbors/pair.bin"
    obj = Object((ITEMS / p).read_bytes())
    for start, name in ((0x5921480, "recording"), (0x5921e20, "timed")):
        function, = [s for s in obj.symbols if s[1] == 2 and s[0] == name]
        require(function[4] == 2450, "precheck extent")
        for address, offset in ((0x93801d, 0x50c), (0x938031, 0x528)):
            section, at = obj.referenced(function, offset)
            data = obj.data(section)
            require(at == 0 and len(data) == 20, "vault address constant")
            yield address, "literal", p, start, offset, data


def build(node):
    placed = {r["start"]: r for r in json.loads((HERE / "records.json").read_text())["records"]}
    blob, rows, seen = bytearray(), [], {}
    for address, kind, path, function, offset, data in objects():
        field, = [f for f in placed[function]["fields"] if f["offset"] == offset]
        require(field["to"] == "data" and field["destination"] == address,
                f"{function:#x}+{offset:#x} does not name {address:#x}")
        require(node.read(address, len(data)) == data, f"{address:#x}: compiled bytes differ from node #115")
        reader = dict(function=function, offset=offset)
        if address in seen:
            require(seen[address]["sha256"] == digest(data), "two readers disagree")
            seen[address]["readers"].append(reader)
            continue
        row = dict(address=address, size=len(data), section=node.section(address), kind=kind,
                   source="research/work-items/" + path, offset=len(blob), sha256=digest(data), readers=[reader])
        seen[address] = row
        rows.append(row)
        blob += data
    return bytes(blob), "[\n " + ",\n ".join(json.dumps(r, sort_keys=True) for r in rows) + "\n]\n"


def main(argv):
    require(argv in ([], ["--check"], ["--write"]), __doc__)
    blob, text = build(place.Node())
    if argv == ["--write"]:
        (HERE / "data.bin").write_bytes(blob)
        (HERE / "data.json").write_text(text)
    require((HERE / "data.bin").read_bytes() == blob, "data.bin differs")
    require((HERE / "data.json").read_text() == text, "data.json differs")
    for row in json.loads(text):
        readers = ", ".join(f"{r['function']:#x}+{r['offset']:#x}" for r in row["readers"])
        print(f"{row['address']:#x} {row['kind']} {row['size']} bytes equal, read at {readers}")
    print(f"{len(json.loads(text))} data objects, {len(blob)} bytes")


if __name__ == "__main__":
    main(sys.argv[1:])
