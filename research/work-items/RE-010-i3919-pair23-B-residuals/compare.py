"""RE-010 #3919. Four #115 residuals and two branches of the er element writer."""
import hashlib
import json
import struct
import sys
from pathlib import Path

import capstone as cs
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP, X86_REG_RSP

sys.path.insert(0, "tools")
from x86_115 import BINARY, Image

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = Path("research/work-items")
BORROWED, OWNED = 0x3694D30, 0x3695200
JSON, ROW = 0x3699620, 0x40630D0
NEW_PC = "RE-002-node115-pc-field-writers/census.json"
OLD_PC = "RE-002-node115-deps-pc-serialize/census.json"
DIFFS = [485, 517, 1034, 1523, 2244, 2552, 2744, 2788]
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def load_image():
    if not __debug__:
        raise RuntimeError("requires enabled assertions")
    blob = BINARY.read_bytes()
    assert sha(blob) == TARGET
    return Image(blob)


def code(image, start):
    _, end = image.exact_fde(start)
    off = image.offset(start)
    assert image.offset(end - 1) == off + end - start - 1
    return image.blob[off:off + end - start]


def disasm(raw, start):
    ins = list(MD.disasm(raw, start))
    assert sum(i.size for i in ins) == len(raw)
    return ins


def xrefs(image):
    # Call sites within exact enclosing FDEs, and the field key passed to write_str.
    for caller, site, expected in [
        (0x3699A90, 0x3699DEF, 0x37BB4F0),
        (0x37BB4F0, 0x37BB637, 0x418D3E0),
        (0x418D3E0, 0x418D66E, BORROWED),
        (0x418D3E0, 0x418D7F7, OWNED),
        (0x3F726A0, 0x3F72943, ROW),
        (ROW, 0x4063380, 0x41FE460),
        (JSON, JSON + 473, 0x37BA570),
    ]:
        ins = disasm(code(image, caller), caller)
        i, = [i for i in ins if i.address == site]
        assert i.mnemonic == "call" and i.operands[0].imm == expected
        image.exact_fde(expected)
        print("edge", hex(caller), hex(site), i.bytes.hex(), hex(expected))
    field = {i.address: i for i in disasm(code(image, 0x37BB4F0), 0x37BB4F0)}
    lea = field[0x37BB610]
    assert lea.mnemonic == "lea" and lea.operands[1].mem.base == X86_REG_RIP
    target = lea.address + lea.size + lea.disp
    assert target == 0x79D38B and field[0x37BB617].op_str == "edx, 2"
    assert field[0x37BB61F].operands[0].imm == 0x41C6110
    assert image.blob[image.offset(target):image.offset(target)+2] == b"er"
    print("field", hex(lea.address), lea.bytes.hex(), hex(target), "er")


def stack_flags(raw, old):
    # Recheck all direct rsp-relative accesses overlapping the two flag slots.
    found = []
    for i in disasm(raw, ROW):
        for op in i.operands:
            if op.type != X86_OP_MEM or op.mem.base != X86_REG_RSP:
                continue
            assert not op.mem.index
            d = op.mem.disp
            if d < 0x90 and d + op.size > 0x80:
                assert d in (0x80, 0x88) and op.size in (1, 8)
                found.append((i.address - ROW + i.disp_offset, d, i.mnemonic, op.size))
                print("flag", "Rust" if old else "ELF", hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
    assert [v[0] for v in found] == DIFFS
    for k, (disp, opcode, width) in enumerate([v[1:] for v in found]):
        assert disp == (0x88 if k % 2 == int(old) else 0x80)
        assert (opcode, width) == [("mov", 8), ("cmp", 8), ("mov", 8), ("test", 1)][k // 2]


def check(image, va, packet, expected):
    data = json.loads((BASE / packet).read_bytes())
    row, = [r for r in data["records"] + data.get("copies", []) if r["start"] == va]
    dst = code(image, va)
    assert va + len(dst) == row["end"]
    srcfile = (BASE / packet).with_name("bodies.bin")
    src = srcfile.read_bytes()[row["source_offset"]:][:len(dst)]
    assert len(src) == len(dst) and sha(src) == row["source_body_sha256"]
    if "target_body_sha256" in row:
        assert sha(dst) == row["target_body_sha256"]
    else:
        assert dst.hex() == row["target"]
    # The compiler field must coincide with an actual target rel32 or RIP disp32.
    instructions = disasm(dst, va)
    mask = set()
    fields = []
    for rel in row["relocations"]:
        at = rel["offset"]
        kind = rel.get("kind", rel.get("type"))
        assert (rel["width"], rel["addend"]) == (4, -4) and kind in (2, 4, 9)
        assert src[at:at+4] == bytes(4)
        block = set(range(at, at+4))
        assert not block & mask
        mask |= block
        ins, = [i for i in instructions if i.address <= va + at < i.address + i.size]
        dest = va + at + 4 + struct.unpack_from("<i", dst, at)[0]
        if kind == 4:
            assert ins.mnemonic in ("call", "jmp") and ins.operands[0].type == X86_OP_IMM
            assert (ins.imm_size, ins.address + ins.imm_offset, ins.operands[0].imm) == (4, va+at, dest)
        else:
            assert (ins.disp_size, ins.address + ins.disp_offset) == (4, va+at)
            assert any(o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP for o in ins.operands)
            assert ins.address + ins.size + ins.disp == dest
        fields.append((at, kind, dest))
    def differences(candidate, excluded):
        return [i for i, (a, b) in enumerate(zip(candidate, dst, strict=True))
                if a != b and i not in excluded]

    diff = differences(src, set())
    fixed = differences(src, mask)
    assert (len(dst)-len(diff), len(mask), len(fixed)) == expected
    print("comparison", hex(va), packet, len(dst), *expected, sha(src), sha(dst))
    print("raw_difference_offsets", *diff)
    print("non_relocation_difference_offsets", *fixed)
    print("offset_kind_target", *(f"{at}/{kind}/{dest:#x}" for at, kind, dest in fields))
    if va == ROW:
        assert fixed == DIFFS
        stack_flags(dst, False)
        stack_flags(src, True)
    if packet == NEW_PC:
        if va == BORROWED:
            keys = bytes(image.blob[image.offset(d)] for _, k, d in fields if k == 2)
            assert keys == b"pPc"
            helpers = [0x3D4F6D0, 0x3D50270] + [0x41C6110, 0x3D517E0] * 3
        else:
            helpers = [0x3D4F9A0, 0x3D50540] + [0x3D51450] * 3 + [0x43BD910] * 6
        assert helpers == [d for _, k, d in fields if k == 4]
        for helper in helpers:
            image.exact_fde(helper)
    if not fixed:
        changed = bytearray(src)
        changed[0] ^= 1
        assert differences(changed, mask) == [0]
        first = fields[0][0]
        assert differences(src, mask - set(range(first, first + 4)))
        print("controls first opcode flip and omitted first relocation rejected")


def main():
    image = load_image()
    print("RE-010-i3919-pair23-B-residuals", TARGET)
    xrefs(image)
    for va, packet, metrics in [
        (BORROWED, OLD_PC, (359, 44, 8)),
        (BORROWED, NEW_PC, (367, 44, 0)),
        (OWNED, OLD_PC, (639, 44, 8)),
        (OWNED, NEW_PC, (647, 44, 0)),
        (JSON, "RE-010-p15-bookflags-abci-copy/comparison.json", (978, 180, 1)),
        (JSON, "RE-010-node115-bookflags-signed-entry/records.json", (979, 180, 0)),
        (ROW, "RE-001-node115-l1-ust-row/windows.json", (3927, 320, 8)),
    ]:
        check(image, va, packet, metrics)


if __name__ == "__main__":
    main()
