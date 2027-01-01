"""RE-001 #3914. Static comparison of the primary agent write on Linux node #115."""
import argparse
import io
import json
from pathlib import Path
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


BASE = HERE.parent / "RE-010-node115-agent-approve-partial"
WINDOW_PREFIX = "node115-i3914-primary-approval-"
START, END = 0x3be8990, 0x3be8dc1
SIZE = END - START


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
        require(0 <= offset and 0 <= size and offset + size <= len(self.data),
                "read extent")
        return self.data[offset:offset+size]

    def extent(self, va, size):
        fde, = [r for r in self.fdes if r["start"] == va]
        text = self.elf.get_section_by_name(".text")
        require(text["sh_addr"] <= va and va+size <= text["sh_addr"]+text["sh_size"], ".text")
        require(fde["end"] == va+size and fde["lsda"] is not None, "extent/LSDA")
        for key in ("cie", "fde"):
            addr = fde[key]
            length, = struct.unpack("<I", self.read(addr, 4))
            fde[key+"_hex"] = self.read(addr, length+4).hex()
        return fde


def dest(body, va, off):
    return va+off+4+struct.unpack_from("<i", body, off)[0]


# Keyed by the displacement field, relative to the start of the function.
CALLS = {
    0x70: 0x4716b00, 0xb8: 0x4716d90, 0x100: 0x4717440, 0x12d: 0x3eca380,
    0x140: 0x4715c00, 0x179: 0x4717440, 0x18f: 0x3eccdb0, 0x19f: 0x4717440,
    0x1ca: 0x3eca380, 0x359: 0x3900d60, 0x390: 0x4717440, 0x3be: 0x3eca790,
    0x3f4: 0x392ffe0, 0x41f: 0x392ffe0, 0x427: 0x63f0a50,
}
GOT = {0x22f: 0x64e0f70, 0x28c: 0x64e0f78, 0x2fe: 0x64e0aa0, 0x42d: 0x64df4c0}
HELPERS = {0x64e0f70: 0x15ed960, 0x64e0f78: 0x162a9a0,
           0x64e0aa0: 0x16290d0, 0x64df4c0: 0x1680cab}
DATA = {0x229: 0x458e08, 0x329: 0x4679d0}
LITERALS = {0x458e08: struct.pack("<d", 6.0), 0x4679d0: bytes.fromhex("ded6ff7f7f510100ffc99a3b")}
SITES = CALLS | GOT | DATA


def resume(image, va):
    insn = image.read(va, 6)
    require(insn[:2] == b"\xff\x25", "PLT stub")
    slot = dest(insn, va, 2)
    sym = image.elf.get_section_by_name(".dynsym")
    rel, = [r for r in image.elf.get_section_by_name(".rela.plt").iter_relocations()
            if r["r_offset"] == slot]
    require(rel["r_info_type"] == 7 and sym.get_symbol(rel["r_info_sym"]).name == "_Unwind_Resume",
            "PLT import")
    return slot


def unwind(image, va):
    f = image.extent(va, SIZE)
    # LPStart omitted, indirect PC-relative type table, 29 bytes of ULEB call sites.
    lsda = image.read(f["lsda"], 36)
    require(lsda[:5] == bytes.fromhex("ff9b21011d"), "LSDA encoding")
    f["lsda_hex"] = lsda.hex()
    cie = bytes.fromhex(f["cie_hex"])
    f["personality_slot"] = f["cie"] + 19 + struct.unpack_from("<i", cie, 19)[0]
    f["personality"] = image.relative[f["personality_slot"]]
    return f


def capture(node):
    require(digest(node.data) == SHA, "wrong release")
    caller = 0x2c75ba8
    call = node.read(caller, 6)
    require(call[:2] == b"\xff\x15" and dest(call, caller, 2) == 0x64e7ed0 and
            [v for v, d in node.relative.items() if d == START] == [0x64e7ed0], "caller")
    body = node.read(START, SIZE)
    require(all(dest(body, START, o) == d for o, d in SITES.items()), "target displacement")
    require(all(node.relative[k] == v for k, v in HELPERS.items()), "target GOT")
    for va, data in LITERALS.items():
        require(node.read(va, len(data)) == data, "target literal")
    entries = {r["start"]: r["end"] for r in node.fdes}
    endpoints = {hex(v): hex(entries[v]) for v in sorted(
        (set(CALLS.values()) - {0x63f0a50}) | set(HELPERS.values()))}
    return body, dict(fde=unwind(node, START), helper_fdes=endpoints,
                      caller=hex(caller), slot="0x64e7ed0", resume_slot=hex(resume(node, 0x63f0a50)))


def rebuild(path):
    image = Image(path)
    symbols = image.elf.get_section_by_name(".symtab")
    sym, = [s for s in symbols.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"
            and "7approve17h" in s.name]
    start = sym["st_value"]
    require(sym["st_size"] == SIZE, "probe size")
    personality, = [s for s in symbols.iter_symbols() if s.name == "rust_eh_personality"]
    require(personality["st_value"] == unwind(image, start)["personality"], "probe personality")
    body = image.read(start, SIZE)
    baseline = json.loads((BASE / "records.json").read_text())
    edges, rows = {}, []
    for r in image.elf.get_section_by_name(".rela.text").iter_relocations():
        off = r["r_offset"] - start
        if not 0 <= off < SIZE:
            continue
        kind = r["r_info_type"]
        require(r["r_addend"] == -4 and kind == (4 if off in CALLS else 9 if off in GOT else 2),
                "relocation kind or addend")
        d = dest(body, start, off)
        s = symbols.get_symbol(r["r_info_sym"])
        address = SITES[off]
        row = dict(offset=off, width=4, type=kind, addend=-4, target_va=hex(address), probe_va=hex(d))
        if off in DATA:
            literal = LITERALS[address]
            require(image.read(d, len(literal)) == literal, "probe data")
            row["literal"] = literal.hex()
        elif off in GOT:
            require(body[off-2:off] == b"\xff\x15" and baseline["got"][hex(address)] in s.name, "GOT")
            d = image.relative[d]
            row.update(target_helper=hex(HELPERS[address]), probe_helper=hex(d))
        else:
            require(body[off-1] == 0xe8, "direct call")
            if off == 0x427:
                require(s.name == "_Unwind_Resume" and s["st_value"] == 0, "PLT symbol")
                row["probe_resume_slot"] = hex(resume(image, d))
            else:
                require(baseline["callees"][hex(address)] in s.name, "direct symbol")
        if off != 0x427:
            require(d == s["st_value"], "symbol endpoint")
        require(edges.setdefault(address, d) == d, "inconsistent helper")
        if off not in DATA:
            row.update(symbol=s.name, symbol_size=s["st_size"])
        rows.append(row)
    require(len(edges) == len(set(edges.values())), "unexpected folded helper")
    require(sorted(r["offset"] for r in rows) == sorted(SITES), "relocation coverage")
    return body, unwind(image, start), rows


def check_unwind(t, p):
    require(t["personality"] == 0x5cad7b0, "node personality")
    for name, skips in (("cie_hex", [(19, 23)]), ("fde_hex", [(4, 12), (17, 21)]), ("lsda_hex", [])):
        a, b = bytes.fromhex(t[name]), bytes.fromhex(p[name])
        require(len(a) == len(b) and all(x == y or any(lo <= i < hi for lo, hi in skips)
                for i, (x, y) in enumerate(zip(a, b))), name)


def controls(body, target, rows):
    for i in range(SIZE):
        changed = bytearray(target)
        changed[i] ^= 1
        require(not compare(body, changed, rows)["relocation_qualified"] or
                any(dest(changed, START, o) != v for o, v in SITES.items()), "undetected mutation")
    for bad in (body[:-1], body + b"\0"):
        try:
            compare(bad, target, rows)
        except ValueError:
            continue
        raise ValueError("accepted wrong extent")
    old = compare((BASE / "body.bin").read_bytes(), target, rows)
    require(old["non_relocation_difference_offsets"] == [329, 330, 334, 498, 499, 503], "prior residue")
    return dict(byte_flips=SIZE, extent_changes=2, prior_differences=old["non_relocation_difference_offsets"])


def build_delta(records, bodies_sha, census_sha):
    record, = records
    require(record["comparison"]["relocation_qualified"], "unverified body")
    path = HERE.relative_to(ROOT).as_posix()
    binary, evidence = path + "/bodies.bin", path + "/census.json"
    window = dict(
        id=WINDOW_PREFIX + "3be8990", component="l1-shared", target="node115",
        label="Primary agent approval, renewal and zero-key removal (0x3be8990)",
        start=START, end=END, target_body_sha256=record["target_body_sha256"],
        source=dict(path=binary, encoding="binary", offset=0, length=SIZE,
                    body_sha256=record["source_body_sha256"]),
        source_kind="Independent Rust 1.95.0 ThinLTO probe",
        boundary_basis="Full #115 .text FDE, rebuilt STT_FUNC and FDE with 21 checked .rela.text fields",
        evidence=evidence, relocations=dict(path=evidence, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={binary: bodies_sha, evidence: census_sha})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    target, details = capture(Image(ROOT / "artifacts/node/115/hl-node"))
    first, second = [rebuild(args.directory / d / "release/agent_approve_probe") for d in ("first", "second")]
    require(first == second, "build drift")
    body, fde, rows = first
    check_unwind(details["fde"], fde)
    result = compare(body, target, rows)
    require(result["relocation_qualified"], "body mismatch")
    rejected = controls(body, target, rows)
    record = dict(start=START, end=END, source_offset=0, target_body_sha256=digest(target), source_body_sha256=digest(body),
                  target=details, source_fde=fde, relocations=rows, builds=2, comparison=result, controls=rejected)
    doc = dict(target_sha256=SHA, records=[record])
    for name, data in [("bodies.bin", body), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name+" drift")
    print(SHA, hex(START), json.dumps(result))
    print("Two builds agree. Unwind check passed.", json.dumps(rejected))


if __name__ == "__main__":
    main()
