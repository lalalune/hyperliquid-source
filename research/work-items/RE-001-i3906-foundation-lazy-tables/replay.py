"""RE-001 #3906. Compare the four initial LazyLock states and their callbacks."""
import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from struct import iter_unpack, pack

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# VA, full object size, initializer VA, initializer extent, empty table constant
TABLES = {
    "RANDOM": (0x64F00B0, 64, 0x154D2A0, 101, 0x63FDC98),
    "NAMES": (0x64F0130, 48, 0x154D220, 33, 0x63FDC98),
    "ORDER": (0x64F0160, 48, 0x154D220, 33, 0x63FDC98),
    "COUNTERS": (0x64F01E0, 48, 0x1570BD0, 29, 0x63FEC90),
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def relocations(obj, section):
    rela = obj.get_section_by_name(".rela" + section.name)
    require(rela and obj.get_section(rela["sh_info"]).name == section.name, "RELA owner")
    symtab = obj.get_section(rela["sh_link"])
    for r in rela.iter_relocations():
        symbol = symtab.get_symbol(r["r_info_sym"])
        yield r["r_offset"], r["r_info_type"], r["r_addend"], symbol


def referent(obj, symbol):
    require(symbol["st_value"] == 0 and isinstance(symbol["st_shndx"], int), "section start")
    return obj.get_section(symbol["st_shndx"])


def pointer(obj, section):
    (entry,) = relocations(obj, section)
    off, kind, addend, symbol = entry
    require((off, kind, addend) == (0, 1, 0), "expected one absolute function or data pointer")
    return referent(obj, symbol)


def extract(build):
    result = {}
    for path in sorted((build / "release/deps").glob("tables-*.tables.*.rcgu.o")):
        obj = ELFFile(BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] != "STT_OBJECT":
                continue
            for name, (_, size, _, n, _) in TABLES.items():
                if not sym.name.startswith(f"_ZN6tables{len(name)}{name}17h"):
                    continue
                require(name not in result and sym["st_size"] == size, "table extent")
                cell = referent(obj, sym)
                require(cell.name == ".data." + sym.name and cell.data_size == size, "cell section")
                fn = pointer(obj, cell)
                require("FnOnce9call_once" in fn.name and fn.data_size == n, "callback")
                fields = []
                for off, kind, addend, target in relocations(obj, fn):
                    if kind == 2:
                        const = referent(obj, target)
                        require(const.data() == bytes(32), "empty table words")
                        group = pointer(obj, const)
                        require(group.data()[:16] == b"\xff" * 16, "empty control group")
                        label = const.name
                    else:
                        label = target.name
                    fields.append([off, kind, addend, label])
                result[name] = dict(symbol=sym.name, raw=cell.data().hex(), shim=fn.name,
                                    code=fn.data().hex(), fields=fields)
    require(result.keys() == TABLES.keys(), "missing table")
    return result


def place(name, row):
    _, _, va, n, constant = TABLES[name]
    buf = bytearray.fromhex(row["code"])
    require(len(buf) == n, "shim extent")
    offsets = {101: [10, 31, 50, 82, 92], 33: [13, 24], 29: [9, 20]}[n]
    require([x[0] for x in row["fields"]] == offsets, "shim fields")
    constants, tls = [], []
    for off, kind, addend, symbol in row["fields"]:
        require(buf[off:off+4] == bytes(4), "nonempty operand")
        if kind == 2:
            require(symbol.startswith(".data.rel.ro.") and
                    addend == (-4 if not constants else 12), "table halves")
            constants.append(symbol)
            value = constant + addend - (va + off)
        elif kind == 22:
            require(n == 101 and addend == -4 and "RandomState3new4KEYS" in symbol, "TLS")
            tls.append(symbol)
            before, after = {10: ("488b1d", "48c7c3"), 82: ("48033d", "488dbf")}[off]
            require(buf[off-3:off].hex() == before, "TLS instruction")
            buf[off-3:off] = bytes.fromhex(after)
            value = -0x450
        else:
            require((off, kind, addend) == (92, 4, -4) and "get_or_init_slow" in symbol, "slow path")
            value = 0x15D2E70 + addend - (va + off)
        buf[off:off+4] = pack("<i", value)
    require(len(constants) == 2 and len(set(constants)) == 1, "constant identity")
    require((len(tls) == 2 and tls[0] == tls[1]) if n == 101 else not tls, "TLS identity")
    return bytes(buf)


def verify(rows):
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha256(data).hexdigest() == DIGEST, "node #115")
    elf = ELFFile(BytesIO(data))

    def read(section, va, n):
        s = elf.get_section_by_name(section)
        off = va - s["sh_addr"]
        require(0 <= off <= s["sh_size"] - n, "ELF extent")
        pos = s["sh_offset"] + off
        return data[pos:pos+n]

    dynamic = {a: (k, v) for a, k, v in iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
               if 0x63FDC98 <= a < 0x64F0210}
    require(read(".rodata", 0x450150, 16) == b"\xff" * 16, "target empty controls")
    require(rows["NAMES"]["shim"] == rows["ORDER"]["shim"], "shared initializer")
    raw = bytearray()
    records = {}
    for name, (va, size, init, n, const) in TABLES.items():
        row = rows[name]
        cell = bytes.fromhex(row["raw"])
        require(cell == read(".data", va, size) == bytes(size - 8) + pack("<Q", 3), name)
        require([(i, dynamic[va+i]) for i in range(size) if va+i in dynamic] == [(0, (8, init))],
                "dynamic callback slot")
        require(read(".data.rel.ro", const, 32) == bytes(32) and
                [(i, dynamic[const+i]) for i in range(32) if const+i in dynamic] == [(0, (8, 0x450150))],
                "target table constant")
        target = read(".text", init, n)
        require(place(name, row) == target, "initializer placement")
        records[name] = dict(address=va, offset=len(raw), size=size, compiled=row,
                             placed_sha256=sha256(target).hexdigest(),
                             relocations=[dict(offset=0, width=8, kind=8, addend=init)])
        raw.extend(cell)
    return dict(target_sha256=DIGEST, tables=records), bytes(raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    path, blob = HERE / "records.json", HERE / "cells.bin"
    if args.build:
        rows = extract(args.build)
    else:
        require(not args.write, "writing needs a fresh build")
        rows = {k: v["compiled"] for k, v in json.loads(path.read_text(encoding="utf-8"))["tables"].items()}
    records, raw = verify(rows)
    if args.write:
        path.write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
        blob.write_bytes(raw)
    require(records == json.loads(path.read_text(encoding="utf-8")) and blob.read_bytes() == raw, "record drift")
    print(f"{DIGEST} | 4 LazyLocks, {len(raw)} exact file bytes, 4 RELATIVE slots, 3 placed callbacks")


if __name__ == "__main__":
    main()
