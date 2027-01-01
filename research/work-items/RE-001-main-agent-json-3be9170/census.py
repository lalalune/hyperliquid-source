"""RE-001 #3914. Check the pretty JSON agent serializers, including panic locations."""
import argparse
from typing import NamedTuple
import io
import json
from pathlib import Path
import re
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

WINDOW_PREFIX = "node115-i3914-agent-pretty-json-"


class Case(NamedTuple):
    name: str
    start: int
    end: int
    caller: int
    calls: dict
    got: dict
    data: dict

    @property
    def sites(self):
        return {**self.calls, **self.got, **self.data}


def case(name, start, end, caller, calls, reserve, slots, literals):
    offsets = list(calls) + list(reserve) + list(slots) + list(literals) + ([0x70, 0x60] if name == 'ExtraAgent' else [])
    if len(set(offsets)) != len(offsets):
        raise ValueError('overlapping site offsets')
    direct = dict(zip(calls, [(0x46576f0, "serialize_entry"), (0x4713ba0, "serialize_key"),
                              (0x3ee7590, "serialize_raw")], strict=True))
    direct.update({o: (0x43bd910, "do_reserve_and_handle") for o in reserve})
    got = dict(zip(slots, [
        (0x64df508, "memcpy", None),
        (0x64e0b08, "Error6syntax", 0x5c54800),
        (0x64df730, "panicking5panic", 0x1680e60),
        (0x64df520, "panic_const_add_overflow", 0x1681da0),
        (0x64df848, "panic_const_sub_overflow", 0x1681e40),
    ], strict=True))
    data = dict(zip(literals, [
        (0x7ba88c, b"v"),
        (0x7b9b35, b"a"),
        (0x7db8e6, b"internal error: entered unreachable code"),
        (0x6493ad0, (664, 42)),
        (0x64787e0, (2022, 9)),
        (0x64787c8, (2032, 9)),
    ], strict=True))
    if name == "ExtraAgent":
        direct[0x70] = (0x4663600, "serialize_entry")
        data[0x60] = (0x7b9b11, b"n")
    return Case(name, start, end, caller, direct, got, data)


CASES = [
    case("MainAgent", 0x3be9170, 0x3be9435, 0x4660f4d, (0x6c, 0x93, 0xfb),
         (0x1ad, 0x219, 0x256, 0x27a, 0x29e), (0x161, 0x1f9, 0x23e, 0x2b4, 0x2c1),
         (0x5c, 0x86, 0x22c, 0x233, 0x2ae, 0x2bb)),
    case("ExtraAgent", 0x3be99b0, 0x3be9cb5, 0x4666d9f, (0xaf, 0xd8, 0x140),
         (0x1ed, 0x259, 0x296, 0x2ba, 0x2de), (0x1a6, 0x20b, 0x27e, 0x2f4, 0x301),
         (0xa2, 0xcb, 0x26c, 0x273, 0x2ee, 0x2fb)),
]


def build_delta(records, bodies_sha, census_sha):
    folder = HERE.relative_to(ROOT).as_posix()
    body = folder + "/bodies.bin"
    evidence = folder + "/census.json"
    windows = []
    for i, (c, row) in enumerate(zip(CASES, records, strict=True)):
        require(row["comparison"]["relocation_qualified"], "unverified body")
        windows.append(dict(
            id=WINDOW_PREFIX + format(c.start, "x"), component="l1-shared", target="node115",
            label=f"{c.name} Serialize for serde_json PrettyFormatter ({c.start:#x})",
            start=c.start, end=c.end, target_body_sha256=row["target_body_sha256"],
            source=dict(path=body, encoding="binary", offset=row["source_offset"], length=c.end-c.start,
                        body_sha256=row["source_body_sha256"]),
            source_kind="Independent Rust 1.95.0 ThinLTO probe",
            boundary_basis=f"Complete #115 .text FDE, probe STT_FUNC and FDE, {len(c.sites)} checked .rela.text fields",
            evidence=evidence, relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={body: bodies_sha, evidence: census_sha})


class Image:
    def __init__(self, path):
        self.data = path.read_bytes()
        self.elf = ELFFile(io.BytesIO(self.data))
        self.fdes = eh_frame_records(self.data, sections(self.data))[1]
        self.relative = {r["r_offset"]: r["r_addend"] for r in
                         self.elf.get_section_by_name(".rela.dyn").iter_relocations()
                         if r["r_info_type"] == 8}

    def read(self, va, size):
        offset, = self.elf.address_offsets(va, size)
        return self.data[offset:offset+size]

    def extent(self, va, size):
        fde, = [r for r in self.fdes if r["start"] == va]
        text = self.elf.get_section_by_name(".text")
        require(text["sh_addr"] <= va and va+size <= text["sh_addr"]+text["sh_size"], ".text")
        require(fde["end"] == va+size and fde["lsda"] is None, "extent/LSDA")
        for key in ("cie", "fde"):
            addr = fde[key]
            length, = struct.unpack("<I", self.read(addr, 4))
            fde[key+"_hex"] = self.read(addr, length+4).hex()
        return fde


def dest(body, va, off):
    return va+off+4+struct.unpack_from("<i", body, off)[0]


def check_data(image, va, expected):
    if isinstance(expected, bytes):
        require(image.read(va, len(expected)) == expected, "literal drift")
        return expected.decode()
    length, line, column = struct.unpack("<QII", image.read(va+8, 16))
    path = image.read(image.relative[va], length)
    require(path.endswith(b"/src/ser.rs") and b"serde_json" in path and
            (line, column) == expected, "serde_json panic location")
    return dict(line=line, column=column, path_sha256=digest(path))


def check_memcpy(image, slot):
    dyn = image.elf.get_section_by_name(".dynsym")
    r, = [r for r in image.elf.get_section_by_name(".rela.dyn").iter_relocations()
          if r["r_offset"] == slot]
    require(r["r_info_type"] == 6 and dyn.get_symbol(r["r_info_sym"]).name == "memcpy", "memcpy")


def capture(node, c):
    text = node.elf.get_section_by_name(".text")
    code = text.data()
    calls = [text["sh_addr"]+m.start() for m in re.finditer(b"\xe8", code)
             if m.start()+5 <= len(code) and dest(code, text["sh_addr"], m.start()+1) == c.start]
    require(calls == [c.caller] and c.start not in node.relative.values(), "references")
    body = node.read(c.start, c.end-c.start)
    endpoints = {}
    for off, (address, *_) in c.sites.items():
        require(dest(body, c.start, off) == address, "wrong target displacement")
        if off in c.data:
            endpoints[hex(address)] = check_data(node, address, c.data[off][1])
            continue
        if off in c.got:
            if c.got[off][2] is None:
                check_memcpy(node, address)
                endpoints[hex(address)] = "memcpy"
                continue
            require(node.relative[address] == c.got[off][2], "node GOT")
            address = node.relative[address]
        fde, = [f for f in node.fdes if f["start"] == address]
        endpoints[hex(c.sites[off][0])] = [hex(address), hex(fde["end"])]
    return body, node.extent(c.start, c.end-c.start), endpoints


def rebuild(path, c):
    image = Image(path)
    symbols = image.elf.get_section_by_name(".symtab")
    sym, = [s for s in symbols.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"
            and c.name in s.name and "9serialize" in s.name]
    start = sym["st_value"]
    require(sym["st_size"] == c.end-c.start, "probe size")
    body = image.read(start, c.end-c.start)
    targets, rows = {}, []
    for r in image.elf.get_section_by_name(".rela.text").iter_relocations():
        off = r["r_offset"]-start
        if not 0 <= off < len(body):
            continue
        kind = r["r_info_type"]
        require(r["r_addend"] == -4 and kind == (4 if off in c.calls else 9 if off in c.got else 2),
                "relocation mismatch")
        d = dest(body, start, off)
        s = symbols.get_symbol(r["r_info_sym"])
        address, expected, *_ = c.sites[off]
        if off in c.data:
            require(body[off-3:off-1] == b"\x48\x8d", "lea")
            detail = check_data(image, d, expected)
            if isinstance(detail, dict):
                detail.pop("path_sha256")  # absolute checkout path varies
        else:
            require(expected in s.name, "callee name")
            detail = s.name
            if off in c.calls:
                require(body[off-1] == 0xe8, "direct call")
            elif expected == "memcpy":
                require(body[off-3:off] == b"\x48\x8b\x2d", "memcpy slot load")
                check_memcpy(image, d)
                d = 0
            else:
                require(body[off-2:off] == b"\xff\x15", "GOT call")
                d = image.relative[d]
        require(d == s["st_value"] == targets.setdefault(address, d), "probe destination")
        rows.append(dict(offset=off, width=4, type=kind, addend=-4, target_va=hex(address),
                         probe=detail, probe_symbol_va=hex(d)))
    require(sorted(r["offset"] for r in rows) == sorted(c.sites), "relocation coverage")
    return body, image.extent(start, c.end-c.start), rows


def check_case(node, directory, c, offset):
    target, t, endpoints = capture(node, c)
    first, second = [rebuild(directory / b / "release/hl_l1s_maser_bin", c) for b in ("first", "second")]
    require(first == second, "build drift")
    body, p, rows = first
    cmp = compare(body, target, rows)
    require(cmp["relocation_qualified"], "code mismatch")
    for i in range(len(body)):
        bad = bytearray(target)
        bad[i] ^= 1
        require(not compare(body, bad, rows)["relocation_qualified"] or
                any(dest(bad, c.start, o) != spec[0] for o, spec in c.sites.items()), "undetected mutation")
    for bad in (body[:-1], body+b"\x00"):
        try:
            compare(bad, target, rows)
        except ValueError:
            continue
        raise ValueError("missed extent")
    record = dict(start=c.start, end=c.end, source_offset=offset, target_body_sha256=digest(target),
                  source_body_sha256=digest(body), target_fde=t, source_fde=p, builds=2,
                  target_endpoints=endpoints, direct_call=hex(c.caller), relocations=rows, comparison=cmp,
                  cie_equal=t["cie_hex"] == p["cie_hex"], fde_equal_after_pointers=t["fde_hex"][24:] == p["fde_hex"][24:],
                  byte_mutations_rejected=len(body), extent_mutations_rejected=2)
    print(SHA, c.name, json.dumps(cmp))
    return record, body


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = Image(ROOT / "artifacts/node/115/hl-node")
    require(digest(node.data) == SHA, "SHA mismatch")
    records, body, edges = [], b"", {}
    for c in CASES:
        record, chunk = check_case(node, args.directory, c, len(body))
        for row in record["relocations"]:
            target, probe = row["target_va"], row["probe_symbol_va"]
            require(edges.setdefault(target, probe) == probe, "inconsistent endpoint")
        records.append(record)
        body += chunk
    require(len(set(edges.values())) == len(edges), "distinct targets folded")
    doc = dict(target_sha256=SHA, records=records)
    for name, data in [("bodies.bin", body), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name+" drift")
    print("Two equal builds, 1482 byte and four extent controls passed.")


if __name__ == "__main__":
    main()
