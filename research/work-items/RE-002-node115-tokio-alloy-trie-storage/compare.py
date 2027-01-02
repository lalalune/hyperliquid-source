"""RE-002. Compare storage_root_unhashed and the RLP writer control with node 115."""
import argparse
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import struct

import capstone
from elftools.elf.elffile import ELFFile

from build import HERE, ORIGINAL, SPARE, read

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VT = Path("research/work-items/RE-002-node115-tokio-error-vtables/compare.py")
read(VT, "ec6678576e635266a696e61f50b971d788af380287a4912d7ca3d9714bc52936")
spec = importlib.util.spec_from_file_location("vt", VT)
vt = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vt)

ROOT = 0x144B500
CALLER = 0x144A970
# Offset, ELF relocation type, referenced VA, optional GOT destination, compiler symbol token.
EDGES = [
    (97, 4, 0x1449600, None, "SpecFromIter"),
    (161, 9, 0x64DF480, 0x6355830, "_rjem_je_malloc"),
    (815, 2, 0x4559B0, None, ".LCPI"),
    (881, 2, 0x456A70, None, ".LCPI"),
    (956, 2, 0x454F90, None, ".LCPI"),
    (1015, 2, 0x453000, None, ".LCPI"),
    (1459, 9, 0x64DF508, None, "memcpy"),
    (1539, 4, 0x1447070, None, "8add_leaf17h"),
    (1577, 9, 0x64DF4A0, 0x635DE30, "_rjem_je_sdallocx"),
    (1598, 4, 0x1441A60, None, "4root17h"),
    (1611, 4, 0x144BD00, None, "drop_in_place$LT$alloy_trie..hash_builder"),
    (1662, 4, 0x144A680, None, "25insertion_sort_shift"),
    (1683, 9, 0x64DF498, 0x141E264, "handle_error"),
    (1705, 9, 0x64DFB68, 0x144C230, "7ipnsort17h"),
    (1768, 9, 0x64DF4A0, 0x635DE30, "_rjem_je_sdallocx"),
    (1776, 4, 0x63F0A50, None, "_Unwind_Resume"),
    (1817, 9, 0x64DF4A0, 0x635DE30, "_rjem_je_sdallocx"),
    (1830, 4, 0x144BD00, None, "drop_in_place$LT$alloy_trie..hash_builder"),
    (1838, 4, 0x63F0A50, None, "_Unwind_Resume"),
    (1844, 9, 0x64DF4C0, 0x1680CAB, "panic_in_cleanup"),
]
HELPERS = {0x1449600, 0x1447070, 0x1441A60, 0x144BD00, 0x144A680, 0x144C230}


def rip(data, addr, p):
    return addr + p + 4 + struct.unpack_from("<i", data, p)[0]


def check_imports(t):
    elf = ELFFile(io.BytesIO(t.raw))
    symbols = elf.get_section_by_name(".dynsym")
    names = {r["r_offset"]: symbols.get_symbol(r["r_info_sym"]).name
             for section in (".rela.dyn", ".rela.plt")
             for r in elf.get_section_by_name(section).iter_relocations() if r["r_info_type"] in (6, 7)}
    assert names[0x64DF508] == "memcpy"
    stub = elf.get_section_by_name(".plt")
    instruction = t.read(stub, 0x63F0A50, 6)
    assert instruction[:2] == bytes.fromhex("ff25")
    assert names[rip(instruction, 0x63F0A50, 2)] == "_Unwind_Resume"


def helper(t, addr, unit):
    m, code = unit
    result = vt.compare(code, t.body(addr), vt.bare(m["relocations"]))
    assert result["relocation_qualified"]
    return dict(start=addr, source_sha256=vt.digest(code),
                target_sha256=vt.digest(t.body(addr)), comparison=result)


def inspect(t, folder):
    rows = vt.objects(sorted(folder.glob("*.o")), lambda n: "function" if n.startswith("_") else None)
    (m, code), = [(x, b) for x, b in rows if "21storage_root_unhashed17h" in x["symbol"]]
    assert "alloy_trie4root8ethereum" in m["symbol"] and m["object"].startswith("run.liballoy_genesis.")
    assert len(code) == len(t.body(ROOT)) == 1848
    elf = ELFFile(io.BytesIO((folder / m["object"]).read_bytes()))
    assert elf.get_section_by_name(m["section"]).data() == code
    (parent, before), = [(x, b) for x, b in rows if "GenesisAccount$GT$$u20$for$u20$alloy_trie..account" in x["symbol"]]
    ref, = [f for f in parent["relocations"] if f["symbol"] == m["symbol"]]
    assert (ref["offset"], ref["kind"], ref["addend"]) == (147, 4, -4)
    assert t.body(CALLER)[146] == 0xe8 and rip(t.body(CALLER), CALLER, 147) == ROOT
    caller = helper(t, CALLER, (parent, before))
    helpers = {}
    observations = []
    native = t.body(ROOT)
    for row, (p, kind, address, dst, token) in zip(m["relocations"], EDGES, strict=True):
        symbol = row["symbol"]
        assert (row["offset"], row["kind"], row["addend"]) == (p, kind, -4)
        assert token in symbol and rip(native, ROOT, p) == address, (p, symbol)
        wrong = bytearray(native)
        wrong[p] ^= 1
        assert rip(wrong, ROOT, p) != address
        entry = dict(offset=p, address=address, symbol=token)
        if dst:
            assert t.rel[address] == dst
            entry.update(destination=dst)
        if kind == 2:
            const, = elf.get_section_by_name(".symtab").get_symbol_by_name(symbol)
            section = elf.get_section(const["st_shndx"])
            start = const["st_value"]
            value = section.data()[start:start+16]
            assert value == t.read(t.ro, address, 16)
            entry["literal_hex"] = value.hex()
        pc = dst or address
        if pc in HELPERS:
            unit, = [u for u in rows if u[0]["symbol"] == symbol.removeprefix(".text.")]
            helpers[pc] = helper(t, pc, unit)
        observations.append(entry)
    assert set(helpers) == HELPERS
    fields = vt.bare(m["relocations"])
    cross = dict(caller=caller, helpers=list(helpers.values()), edges=observations, relocations=fields)
    return code, vt.compare(code, native, fields), cross


def verify(root):
    target = vt.Image(Path("artifacts/node/115/hl-node"), TARGET)
    check_imports(target)
    release, negative, previous = inspect(target, root / "release")
    spare, comparison, current = inspect(target, root / "spare")
    assert current == previous
    assert negative["raw_equal_bytes"] == 1760
    assert negative["non_relocation_difference_offsets"] == list(range(1435, 1452))
    assert release[:1435] == spare[:1435] and release[1452:] == spare[1452:]
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    order = [[f"{i.mnemonic} {i.op_str}" for i in decoder.disasm(body[1435:1452], 0)]
             for body in (release, spare)]
    assert len(order[0]) == 4 and order[0][2:] + order[0][:2] == order[1]
    assert comparison["raw_equal_bytes"] == 1777 and comparison["non_relocation_bytes"] == 1768
    assert comparison["relocation_qualified"] and not comparison["raw_equal"]
    fields = current["relocations"]
    base = target.text["sh_addr"]
    same = [a for a, end in target.frames.items()
            if end-a == 1848 and base <= a < end <= base+target.text["sh_size"]]
    assert len(same) == 10
    assert [a for a in same if vt.compare(spare, target.body(a), fields)["relocation_qualified"]] == [ROOT]
    assert not any(vt.compare(release, target.body(a), fields)["relocation_qualified"] for a in same)
    native = target.body(ROOT)
    vt.negative_controls(spare, native, fields)
    for shift in (-1, 1):
        shifted = target.read(target.text, ROOT + shift, len(spare))
        assert not vt.compare(spare, shifted, fields)["relocation_qualified"]
    report = dict(target_sha256=TARGET, start=ROOT, end=ROOT + len(spare),
                  target_body_sha256=vt.digest(native), source_body_sha256=vt.digest(spare),
                  same_size_fdes=sorted(same), comparison=comparison, release_comparison=negative,
                  release_body_sha256=vt.digest(release), release_rs=ORIGINAL, spare_rs=SPARE,
                  release_order=order[0], spare_order=order[1], **current)
    print("storage_root_unhashed 0x144b500..0x144bc38")
    print("Release", negative["raw_equal_bytes"], "raw, 17 literal differences", order[0])
    print("Spare writer", comparison["raw_equal_bytes"], "raw, 1768/1768 literal", order[1])
    print("Unique among 10 complete equal-length FDEs, caller and 6 helpers checked in both builds")
    print("Rejected 1768 literal flips, 20 field omissions, 20 redirected operands per build, 2 shifts")
    return {"records.json": json.dumps(report, indent=2, sort_keys=True).encode() + b"\n",
            "bodies.bin": spare, "release.bin": release}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target_dir", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    for name, data in verify(args.target_dir).items():
        if args.write:
            (HERE / name).write_bytes(data)
        assert data == (HERE / name).read_bytes(), name
        print(hashlib.sha256(data).hexdigest(), name)
