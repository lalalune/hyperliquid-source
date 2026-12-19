"""Check the compiler's Option layout against the two duplicate-key paths."""
import runpy
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
model = runpy.run_path(str(HERE / "verify.py"))
v = model["v"]
root = model["ROOT"]


def layout(directory):
    with (Path(directory) / "profile-layout.o").open("rb") as stream:
        elf = ELFFile(stream)
        assert elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64"
        data = elf.get_section_by_name(".rodata.ROW_LAYOUT").data()
        none = elf.get_section_by_name(".rodata.DUPLICATE").data()
    fields = struct.unpack("<8Q", data)
    assert fields[-1] == len(none)
    # None has no live payload. Compare only the discriminant word.
    return fields, int.from_bytes(none[:8], "little")


def unwind_import(t):
    entry = 0x63f0a50
    stub = t.read(entry, 6)
    assert stub[:2] == b"\xff\x25"
    slot = entry + 6 + struct.unpack_from("<i", stub, 2)[0]
    with open("artifacts/node/115/hl-node", "rb") as stream:
        elf = ELFFile(stream)
        table = elf.get_section_by_name(".rela.plt")
        rel, = [r for r in table.iter_relocations() if r["r_offset"] == slot]
        assert slot == 0x64ee178 and rel["r_info_type"] == 7 and rel["r_addend"] == 0
        assert elf.get_section(table["sh_link"]).get_symbol(rel["r_info_sym"]).name == "_Unwind_Resume"


def check(t, fields, none):
    stride, key, width, profile, size, name, description, result = fields
    ops = model["shared"]["instructions"](t, root)
    assert key == 0 and width == 16 + 4 and profile + size == stride
    assert result == 32
    assert ops[0x2dade0d].op_str == "xmm0, xmmword ptr [rcx]"
    assert ops[0x2dade11].op_str == f"xmm1, xmmword ptr [rcx + {stride:#x}]"
    assert ops[0x2dade1a].op_str == "xmm0, dword ptr [rcx + 0x10]"
    assert ops[0x2dade1f].op_str == f"xmm2, dword ptr [rcx + {stride+16:#x}]"
    assert ops[0x2dade27].op_str == f"rcx, {stride:#x}"
    assert [ops[a].mnemonic for a in (0x2dade16, 0x2dade2b, 0x2dade2f, 0x2dade33)] == [
        "pcmpeqb", "pcmpeqb", "pand", "pmovmskb"]
    assert ops[0x2dade37].op_str == "edx, 0xffff"
    assert ops[0x2dade3d].mnemonic == "jne" and int(ops[0x2dade3d].op_str, 16) == 0x2dade00
    assert ops[0x2dade3f].op_str == f"rax, {none-1:#x}"
    assert ops[0x2dade49].mnemonic == "inc" and ops[0x2dade49].op_str == "rax"
    assert ops[0x2dade4c].op_str == "qword ptr [rbx], rax"
    base = profile + description + 8
    assert ops[0x2dade58].op_str == f"r13, [r14 + {base:#x}]"
    assert ops[0x2dade70].op_str == f"r13, {stride:#x}"
    for pc, off in [(0x2dade79, name), (0x2dade8a, description)]:
        assert ops[pc].op_str.startswith("rsi, qword ptr [r13 - ")
        assert int(ops[pc].op_str.split(" - ")[1][:-1], 0) == base - profile - off
    for a, out, tag, cmp, error, reg, slot in [
        (0x2793e30, 0x27940af, 0x27940be, 0x27940c8, 0x27940fd, "rbx", "0x50"),
        (0x28194a0, 0x28196e5, 0x28194b6, 0x28196fa, 0x2819739, "r13", "0x128"),
    ]:
        ops = model["shared"]["instructions"](t, a)
        assert ops[out].op_str == f"rdi, [rsp + {slot}]"
        assert ops[tag].op_str == f"{reg}, {none:#x}"
        assert ops[cmp].op_str == f"qword ptr [rsp + {slot}], {reg}"
        branch = ops[cmp + ops[cmp].size]
        assert branch.mnemonic == "je" and int(branch.op_str, 16) == error
        assert v.destination(ops[error]) == 0x5f7454
        assert ops[error+7].op_str == "esi, 0xd"
        assert t.read(0x5f7454, 13) == b"duplicate key"
        assert v.destination(ops[error+12]) == 0x2e322d0


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    first, second = sys.argv[1:]
    fields, tag = layout(first)
    assert Path(first).resolve() != Path(second).resolve()
    assert (fields, tag) == layout(second)
    target = model["state"].Target()
    unwind_import(target)
    check(target, fields, tag)
    for i in range(len(fields)+1):
        wrong = list(fields) + [tag]
        wrong[i] ^= 1
        try:
            check(target, wrong[:-1], wrong[-1])
        except AssertionError:
            continue
        raise ValueError(f"undetected change at index {i}")
    print("#115", model["state"].SHA)
    print("row, key, key size, value, value size, name, description, result size", fields)
    print("None", hex(tag), "duplicate key branches 2/2, mutations rejected 9/9")
