"""Static RE-009 #3910 comparison of the EVM hub directory owner. Never load a target as a program."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE = ROOT / "artifacts/node/115/hl-node"
HUB, VEC, MAP = 0x57C42D0, 0x5B722C0, 0x5162610
UNWIND = 0x63F0A50
SHARD_TEMPLATE, ROOT_TEMPLATE = 0x43AA84, 0x43B857
PANIC, ERROR_VTABLE, LOCATION, WRITE_VTABLE = 0x936246, 0x64B0C30, 0x64B0BE8, 0x64B0BB8
PANIC_TEXT = b"a Display implementation returned an error unexpectedly"
STRING_RS = b"/library/alloc/src/string.rs"
SDALLOCX = (0x64DF4A0, 0x635DE30, "_rjem_sdallocx", 9)
ERROR = (0x64DF498, 0x141E264, "raw_vec12handle_error", 9)
# (target operand, resolved destination, independent source symbol anchor, ELF relocation type)
BINDINGS = {
    HUB: [
        (0x1696D50, 0x1696D50, "Display$GT$3fmt", 2),
        (WRITE_VTABLE, WRITE_VTABLE, "", 2),
        (ROOT_TEMPLATE, ROOT_TEMPLATE, "anon.", 2),
        (0x64DF6F0, 0x1680500, "core3fmt5write", 9),
        (MAP, MAP, "BTreeMap", 4),
        SDALLOCX,
        (PANIC, PANIC, "", 2),
        (ERROR_VTABLE, ERROR_VTABLE, "", 2),
        (LOCATION, LOCATION, "", 2),
        (0x64DF6A0, 0x1680C30, "unwrap_failed", 9),
        SDALLOCX, SDALLOCX,
        (UNWIND, UNWIND, "_Unwind_Resume", 4),
    ],
    VEC: [
        (0x64DF480, 0x6355830, "_rjem_malloc", 9),
        (0x543C610, 0x543C610, "StringNtNt", 2),
        (0x64E2078, 0x1696DB0, "RocksDbShard", 9),
        (SHARD_TEMPLATE, SHARD_TEMPLATE, "anon.", 2),
        (0x64DF6E8, 0x141E3A0, "format_inner", 9),
        (0x64E20C0, 0x16961B0, "OwnedDbDir3new", 9),
        ERROR,
        (0x5B0FC60, 0x5B0FC60, "drop_in_place$LT$alloc..vec..Vec", 4),
        (UNWIND, UNWIND, "_Unwind_Resume", 4),
        (0x64DF4C0, 0x1680CAB, "panic_in_cleanup", 9),
    ],
}
# Bodies compared in the independent link but not credited here (already registered or library code).
HELPERS = (0x1696D50, 0x543C610, MAP)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def dest(data, start, offset):
    return start + offset + 4 + struct.unpack_from("<i", data, offset)[0]


class Image:
    def __init__(self, data):
        self.elf = ELFFile(io.BytesIO(data))
        self.loads = [p for p in self.elf.iter_segments() if p["p_type"] == "PT_LOAD"]
        self.data = data
        dyn = self.elf.get_section_by_name(".rela.dyn").data()
        self.got = {p: v for p, k, v in struct.iter_unpack("<QQq", dyn) if k == 8}
        plt = self.elf.get_section_by_name(".rela.plt")
        names = self.elf.get_section(plt["sh_link"])
        self.imports = {r["r_offset"]: names.get_symbol(r["r_info_sym"]).name
                        for r in plt.iter_relocations() if r["r_info_type"] == 7}

    def read(self, va, size):
        for p in self.loads:
            i = va - p["p_vaddr"]
            if 0 <= i <= p["p_filesz"] - size:
                pos = p["p_offset"] + i
                return self.data[pos:pos + size]
        raise ValueError(f"unmapped {va:#x}")

    def unwind(self, addr):
        stub = self.read(addr, 6)
        require(stub[:2] == b"\xff%" and
                self.imports.get(dest(stub, addr, 2)) == "_Unwind_Resume", "PLT binding")

    def data_item(self, address, kind):
        """Content of a referenced data item of the given target role, wherever it was linked."""
        if kind in (ROOT_TEMPLATE, SHARD_TEMPLATE):
            return self.read(address, 2 if kind == ROOT_TEMPLATE else 5).hex()
        if kind == PANIC:
            return self.read(address, len(PANIC_TEXT)).decode()
        if kind == LOCATION:
            raw = self.read(address, 24)
            length, line, col = struct.unpack_from("<QII", raw, 8)
            name = self.read(self.got[address], length)
            require(name.endswith(STRING_RS), "panic Location file")
            return f"...{STRING_RS.decode()}:{line}:{col}"
        if kind in (ERROR_VTABLE, WRITE_VTABLE):
            # Header words (size, align) and which slots hold relocated pointers.
            n = 4 if kind == ERROR_VTABLE else 6
            words = struct.unpack_from(f"<{n}Q", self.read(address, 8 * n))
            slots = [int(address + 8 * i in self.got) for i in range(n)]
            return f"size={words[1]} align={words[2]} relative_slots={slots}"
        raise ValueError(f"no data rule for {kind:#x}")


def differences(a, b, offsets):
    require(len(a) == len(b), "extent")
    mask = set()
    for off in offsets:
        field = set(range(off, off + 4))
        require(0 <= off <= len(a) - 4 and mask.isdisjoint(field), "field bounds")
        mask.update(field)
    diff = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
    require(mask.issuperset(diff), "non-relocation difference")
    return diff


def check_fields(node, row, source, target):
    start = row["start"]
    fields = row["relocations"]
    diff = differences(source, target, [f["offset"] for f in fields])
    for f, (operand, address, name, kind) in zip(fields, BINDINGS[start], strict=True):
        off = f["offset"]
        require(f["type"] == kind and name in f["symbol"], "symbol")
        require(dest(target, start, off) == operand == f["target_operand"], "target operand")
        resolved = node.got.get(operand) if kind == 9 else operand
        require(resolved == address == f["target_destination"], "target GOT")
        require(dest(source, row["source_va"], off) == f["source_operand"], "source operand")
        if address == UNWIND:
            node.unwind(address)
        elif "data" in f:
            require(node.data_item(address, address) == f["data"], "data item")
    return diff


def context(node):
    # The map collector called by the hub passes the iterator to the recorded vector.
    map_body = node.read(MAP, node.ends[MAP] - MAP)
    require(map_body[0x13] == 0xE8 and dest(map_body, MAP, 0x14) == VEC, "map calls vector")
    # 0x57c4353: mov edx, 2 (Some(EvmState)); 0x5b722d6: cmp bpl, 3 (the None niche).
    require(node.read(0x57C4353, 5) == b"\xba\x02\x00\x00\x00", "EvmState tag")
    require(node.read(0x5B722D6, 4) == b"\x40\x80\xfd\x03", "None niche")
    for off, text in [(0x12, b"Rpc"), (0x27, b"Exchange"), (0x3C, b"EvmState")]:
        va = dest(node.read(0x1696DB0, 78), 0x1696DB0, off)
        require(node.read(va, len(text)) == text, "shard spelling")
    slot = dest(node.read(0x5B0FC60, 240), 0x5B0FC60, 0x34)
    require(slot == 0x64E2100 and node.got[slot] == 0x1697D00, "directory drop")


def target():
    data = NODE.read_bytes()
    require(sha(data) == SHA, "wrong target")
    node = Image(data)
    node.ends = {r["start"]: r["end"] for r in eh_frame_records(data)[1]}
    context(node)
    return node


def extract(node, executable):
    src = Image(executable.read_bytes())
    symbols = src.elf.get_section_by_name(".symtab")
    rels = list(src.elf.get_section_by_name(".rela.text").iter_relocations())

    def fields(a, size):
        return sorted((r for r in rels if a <= r["r_offset"] < a + size),
                      key=lambda r: r["r_offset"])

    def function(token, size):
        sym, = [s for s in symbols.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"
                and token in s.name and s["st_size"] == size]
        return sym

    out = bytearray()
    rows = []
    helpers = {}
    for va, token in [(HUB, "14EvmDirectories7acquire"), (VEC, "SpecFromIter")]:
        size = node.ends[va] - va
        sym = function(token, size)
        a = sym["st_value"]
        body = src.read(a, size)
        original = node.read(va, size)
        links = []
        for r, (operand, address, _, _) in zip(fields(a, size), BINDINGS[va], strict=True):
            offset = r["r_offset"] - a
            callee = symbols.get_symbol(r["r_info_sym"])
            x = dest(body, a, offset)
            y = src.got[x] if r["r_info_type"] == 9 else x
            link = dict(offset=offset, type=r["r_info_type"], addend=r["r_addend"],
                        symbol=callee.name, source_operand=x, source_destination=y,
                        target_operand=operand, target_destination=address)
            if address == UNWIND:
                src.unwind(y)
            elif address in (ROOT_TEMPLATE, SHARD_TEMPLATE, PANIC, LOCATION,
                             ERROR_VTABLE, WRITE_VTABLE):
                link["data"] = src.data_item(y, address)
            else:
                require(y == callee["st_value"], "source symbol binding")
                length = callee["st_size"]
                if address in HELPERS or address == 0x1696DB0:
                    # Secondary comparisons constrain the callee identity only.
                    require(node.ends[address] == address + length, "helper extent")
                    skips = [h["r_offset"] - y for h in fields(y, length)]
                    differences(src.read(y, length), node.read(address, length), skips)
                    link.update(helper_bytes=length, helper_relocation_offsets=skips)
                    helpers[address] = y
                if address == 0x5B0FC60:
                    require("OwnedDbDir" in callee.name, "wrong Arc payload")
            links.append(link)
        row = dict(start=va, end=va + size, source_va=a, source_offset=len(out),
                   symbol=sym.name, target_body_sha256=sha(original),
                   source_body_sha256=sha(body), relocations=links)
        diff = check_fields(node, row, body, original)
        row.update(raw_difference_offsets=diff, raw_equal_bytes=size - len(diff))
        rows.append(row)
        out.extend(body)
    # In the independent link the map collector also calls the recorded vector.
    m = helpers[MAP]
    require(dest(src.read(m, 0x18), m, 0x14) == rows[1]["source_va"], "source map calls vector")
    return dict(target_sha256=SHA, records=rows), bytes(out)


def replay(node, records, data):
    require(records["target_sha256"] == SHA, "digest")
    offset = 0
    for row, start in zip(records["records"], [HUB, VEC], strict=True):
        require(row["start"] == start and row["end"] == node.ends[start], "FDE")
        n = row["end"] - start
        require(row["source_offset"] == offset, "source offset")
        body = data[offset:offset + n]
        actual = node.read(start, n)
        diff = check_fields(node, row, body, actual)
        require(sha(body) == row["source_body_sha256"] and
                sha(actual) == row["target_body_sha256"], "body digest")
        require(diff == row["raw_difference_offsets"] and
                n - len(diff) == row["raw_equal_bytes"], "raw metrics")
        print(f"{start:#x} {n} bytes, {n - len(diff)} raw equal, "
              f"{len(row['relocations'])} bindings, zero differences outside fields")
        offset += n
    require(len(data) == offset, "trailing data")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--elf", type=Path)
    parser.add_argument("--record", action="store_true")
    args = parser.parse_args()
    node = target()
    report, artifact = HERE / "records.json", HERE / "rebuilt.hex"
    if args.elf:
        records, data = extract(node, args.elf)
        if args.record:
            report.write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
            artifact.write_text(data.hex() + "\n", encoding="utf-8")
        require(records == json.loads(report.read_text(encoding="utf-8")) and
                data == bytes.fromhex(artifact.read_text(encoding="utf-8")), "build drift")
    replay(node, json.loads(report.read_text(encoding="utf-8")), bytes.fromhex(artifact.read_text(encoding="utf-8")))
