"""Static RE-009 #3910 comparison. Never load a target as a program."""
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
VEC, MAP = 0x5B80150, 0x5168300
UNWIND = 0x63F0A50
TEMPLATE = 0x43AA84
# Expected operand destination, resolved destination and independent symbol anchor.
ERROR = (0x64DF498, 0x141E264, "raw_vec12handle_error")
MALLOC = (0x64DF480, 0x6355830, "_rjem_malloc")
CLEANUP = (0x64DF4C0, 0x1680CAB, "panic_in_cleanup")
RESUME = (UNWIND, UNWIND, "_Unwind_Resume")
DROP = "drop_in_place$LT$alloc..vec..Vec"
BINDINGS = {
    VEC: [
        ERROR, MALLOC, (0x543C610, 0x543C610, "StringNtNt"),
        (0x64E2078, 0x1696DB0, "RocksDbShard"),
        (TEMPLATE, TEMPLATE, "anon."),
        (0x64DF6E8, 0x141E3A0, "format_inner"),
        (0x64E20C0, 0x16961B0, "OwnedDbDir3new"), ERROR,
        (0x5B0FC60, 0x5B0FC60, DROP), RESUME, CLEANUP,
    ],
    MAP: [
        (VEC, VEC, "SpecFromIter"), MALLOC, (0x4D0BE50, 0x4D0BE50, "bulk_push"),
        (0x64DF4A0, 0x635DE30, "_rjem_sdallocx"),
        (0x53EA0E0, 0x53EA0E0, "insertion_sort_shift_left"),
        (0x64DF490, 0x141E251, "handle_alloc_error"),
        (0x64EBA60, 0x4F3B970, "driftsort_main"),
        (0x51B4900, 0x51B4900, DROP), CLEANUP,
        (0x51B4900, 0x51B4900, DROP), RESUME, CLEANUP,
    ],
}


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
    for f, (operand, address, name) in zip(fields, BINDINGS[start], strict=True):
        off = f["offset"]
        kind = 9 if operand != address else 2 if address in (TEMPLATE, 0x543C610) else 4
        require(f["type"] == kind and f["addend"] == -4 and name in f["symbol"], "symbol")
        require(dest(target, start, off) == operand == f["target_operand"], "target operand")
        resolved = node.got.get(operand) if kind == 9 else operand
        require(resolved == address == f["target_destination"], "target GOT")
        require(dest(source, row["source_va"], off) == f["source_operand"], "source operand")
        if address == UNWIND:
            node.unwind(address)
        elif address == TEMPLATE:
            require(node.read(address, 5) == bytes.fromhex(f["literal"]) == b"\xc0\x01/\xc0\0",
                    "format template")
    return diff


def context(node):
    # The outer caller stores the iterator range and the two tag bytes before the call.
    require(node.read(0x57C44EE, 25).hex() ==
            "48c74424400000000048c74424480200000066c74424500001", "shard iterator")
    call = node.read(0x57C451B, 5)
    require(call[0] == 232 and dest(call, 0x57C451B, 1) == MAP, "caller")
    for start in [0x51B4900, 0x5B0FC60]:
        slot = dest(node.read(start, 240), start, 0x34)
        require(slot == 0x64E2100 and node.got[slot] == 0x1697D00, "directory drop")
    for off, text in [(0x12, b"Rpc"), (0x27, b"Exchange"), (0x3C, b"EvmState")]:
        va = dest(node.read(0x1696DB0, 78), 0x1696DB0, off)
        require(node.read(va, len(text)) == text, "shard spelling")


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
    text = src.elf.get_section_by_name(".rela.text")
    rels = list(text.iter_relocations())

    def fields(a, size):
        return sorted((r for r in rels if a <= r["r_offset"] < a + size),
                      key=lambda r: r["r_offset"])

    out = bytearray()
    rows = []
    for va, token in [(VEC, "SpecFromIter"), (MAP, "BTreeMap")]:
        size = node.ends[va] - va
        sym, = [s for s in symbols.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"
                and token in s.name and "9from_iter" in s.name and s["st_size"] == size]
        a = sym["st_value"]
        body = src.read(a, size)
        original = node.read(va, size)
        links = []
        for r, (operand, address, _) in zip(fields(a, size), BINDINGS[va], strict=True):
            offset = r["r_offset"] - a
            callee = symbols.get_symbol(r["r_info_sym"])
            x = dest(body, a, offset)
            y = src.got[x] if r["r_info_type"] == 9 else x
            link = dict(offset=offset, type=r["r_info_type"], addend=r["r_addend"],
                        symbol=callee.name, source_operand=x, source_destination=y,
                        target_operand=operand, target_destination=address)
            if address == UNWIND:
                src.unwind(y)
            else:
                require(y == callee["st_value"], "source symbol binding")
                length = callee["st_size"]
                if address == TEMPLATE:
                    require(length == 5, "literal size")
                    link["literal"] = src.read(y, length).hex()
                else:
                    require(node.ends[address] == address + length, "helper extent")
                    # Secondary comparisons constrain the callee identity only.
                    # They earn no windows and do not establish transitive identity.
                    skips = [h["r_offset"] - y for h in fields(y, length)]
                    differences(src.read(y, length), node.read(address, length), skips)
                    link.update(helper_bytes=length, helper_relocation_offsets=skips)
                    if address == 0x1696DB0:
                        for off, n in [(0x12, 3), (0x27, 8), (0x3C, 8)]:
                            require(src.read(dest(src.read(y, length), y, off), n)
                                    == node.read(dest(node.read(address, length), address, off), n),
                                    "source shard spelling")
                    if address in (0x51B4900, 0x5B0FC60):
                        require("OwnedDbDir" in callee.name, "wrong Arc payload")
            links.append(link)
        row = dict(start=va, end=va + size, source_va=a, source_offset=len(out),
                   symbol=sym.name, target_body_sha256=sha(original),
                   source_body_sha256=sha(body), relocations=links)
        diff = check_fields(node, row, body, original)
        row.update(raw_difference_offsets=diff, raw_equal_bytes=size - len(diff))
        rows.append(row)
        out.extend(body)
    require(rows[1]["relocations"][0]["source_destination"] == rows[0]["source_va"],
            "map must call the recorded vector")
    return dict(target_sha256=SHA, records=rows), bytes(out)


def replay(node, records, data):
    require(records["target_sha256"] == SHA, "digest")
    offset = 0
    require(records["records"][1]["relocations"][0]["source_destination"] ==
            records["records"][0]["source_va"], "vector linkage")
    for row, start in zip(records["records"], [VEC, MAP], strict=True):
        require(row["start"] == start and row["end"] == node.ends[start], "FDE")
        n = row["end"] - start
        require(row["source_offset"] == offset, "source offset")
        body = data[offset:offset+n]
        actual = node.read(start, n)
        diff = check_fields(node, row, body, actual)
        require(sha(body) == row["source_body_sha256"] and
                sha(actual) == row["target_body_sha256"], "body digest")
        require(diff == row["raw_difference_offsets"] and
                n - len(diff) == row["raw_equal_bytes"], "raw metrics")
        print(f"{start:#x} {n} bytes, {n-len(diff)} raw equal, "
              f"{len(row['relocations'])} bindings, zero differences outside fields")
        offset += n
    require(len(data) == offset, "trailing data")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--elf", type=Path)
    parser.add_argument("--record", action="store_true")
    args = parser.parse_args()
    node = target()
    report, artifact = HERE / "records.json", HERE / "rebuilt.hex"
    if args.elf:
        records, data = extract(node, args.elf)
        if args.record:
            report.write_text(json.dumps(records, indent=2) + "\n")
            artifact.write_text(data.hex() + "\n")
        require(records == json.loads(report.read_text()) and
                data == bytes.fromhex(artifact.read_text()), "build drift")
    replay(node, json.loads(report.read_text()), bytes.fromhex(artifact.read_text()))
