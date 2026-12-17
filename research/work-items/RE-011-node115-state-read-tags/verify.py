#!/usr/bin/env python3
"""Verify the RE-011 state-read tag packet against node #115.

Static checks on the pinned ELF (parsed and decoded with Capstone, never
run): target digest, FDE extents, relocations, the decoders' error-kind jump
tables, the format template, the instruction facts of the two state reads
0x3d48970/0x3d48700, their decoders 0x3d48330/0x3d48180 and the reads'
consumers, and a scan of each read and decoder: every store that overlaps the
result tag word [rbx, rbx+8) is a listed one, rbx (the result pointer) is
written only by the listed prologue, epilogue and landing-pad instructions,
and is read or copied only by the listed ones. Every fact has a corruption
control: one flipped byte (or one injected store or copy) must break it.
Then `emulate.py` regenerates the executed vectors, which must equal the
committed file, its code-byte controls must each change them, and the
instructions not executed must be exactly the landing pads of the reads and
decoders and the sub-tag 2 boxed-drop arms of the consumers.

    python3 verify.py [--binary-only]
"""
import argparse
import importlib.util
import struct
import sys
from pathlib import Path

import capstone
from capstone import x86 as cx

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

READS = {0x3D48970: 0x3D48AE2, 0x3D48700: 0x3D4882D, 0x3D48330: 0x3D484E5, 0x3D48180: 0x3D48321}
CONSUMERS = {0x43C89A0: 0x43C8B17, 0x43C8F80: 0x43C90C5}
LEAVES = (0x3D48020, 0x3D47D20, 0x3D9E820, 0x3D5E960, 0x3262B90, 0x3151E90, 0x4303530, 0x3D57FC0, 0x3D39FD0,
          0x635DE30, 0x5D35050, 0x5D35010, 0x141E3A0, 0x5C3EE30)
RELOCATIONS = {0x64DF4A0: 0x635DE30, 0x64E61B0: 0x5D35050, 0x64E61B8: 0x5D35010, 0x64DF6E8: 0x141E3A0,
               0x64DF4C0: 0x1680CAB, 0x64E0A40: 0x5C3EE30}
TABLES = {0x7BC9B4: (0x3D48292, 0x3D48292, 0x3D482CD, 0x3D482CD, 0x3D482CD, 0x3D482B6, 0x3D482B6),
          0x7BC9D0: (0x3D48439, 0x3D48439, 0x3D48491, 0x3D48491, 0x3D48491, 0x3D4847A, 0x3D4847A)}
TEMPLATE = (0x4304A5, "c0023a20c000")   # "{}: {}" pieces of the decode message
# landing pads: every instruction from here to the FDE end (all end in _Unwind_Resume or the abort slot)
PADS = {0x3D48970: 0x3D48AB9, 0x3D48700: 0x3D48806, 0x3D48330: 0x3D484B0, 0x3D48180: 0x3D482EC}
# sub-tag 2 boxed-drop arms of the consumers
BOXED = {0x43C89A0: {0x43C8ACE, 0x43C8AD1, 0x43C8AD4, 0x43C8ADF, 0x43C8AE2, 0x43C8AE5},
         0x43C8F80: {0x43C906F, 0x43C9072, 0x43C9075}}
# per read or decoder: stores overlapping the tag word, writes of rbx, other reads of rbx (and lea aliases)
TAG_STORES = {0x3D48970: {0x3D48A60, 0x3D48A69, 0x3D48A9D}, 0x3D48700: {0x3D487C6, 0x3D487E9, 0x3D487F2},
              0x3D48330: {0x3D4849E}, 0x3D48180: {0x3D482DA}}
RBX_WRITES = {0x3D48970: {0x3D4897C, 0x3D48AB3, 0x3D48AB9, 0x3D48ACD},
              0x3D48700: {0x3D48709, 0x3D48800, 0x3D48806, 0x3D4881A},
              0x3D48330: {0x3D48344, 0x3D484A8, 0x3D484B0, 0x3D484CC},
              0x3D48180: {0x3D48194, 0x3D482E4, 0x3D482EC, 0x3D48308}}
RBX_READS = {0x3D48970: {0x3D48974, 0x3D48A2B, 0x3D48AA9, 0x3D48AC5, 0x3D48ADA},
             0x3D48700: {0x3D48704, 0x3D487F9, 0x3D48812, 0x3D48825},
             0x3D48330: {0x3D48336, 0x3D484D7},
             0x3D48180: {0x3D48186, 0x3D48313}}

INSNS = [
    # account read 0x3d48970
    (0x3D4897C, "mov rbx, rdi", None, "result pointer"),
    (0x3D4898B, "call 0x3d48020", None, "key builder"),
    (0x3D489B8, "call 0x3d9e820", None, "key view"),
    (0x3D489E0, "call 0x3d5e960", None, "backend get"),
    (0x3D489EC, "neg rcx", None, "first word"),
    (0x3D489EF, "jno 0x3d48a4b", None, "error unless the first word is i64::MIN"),
    (0x3D489F1, "cmp dword ptr [rsp + 8], 1", None, "present iff low dword 1"),
    (0x3D48A0E, "call qword ptr [rip + 0x279d79c]", 0x64E61B0, "value bytes"),
    (0x3D48A21, "call 0x3d48330", None, "account decoder"),
    (0x3D48A2B, "lea rax, [rbx + 8]", None, "payload alias"),
    (0x3D48A2F, "cmp dword ptr [rsp + 0x18], 1", None, "decoder error iff low dword 1"),
    (0x3D48A44, "mov eax, 2", None, "decode error tag 2"),
    (0x3D48A50, "mov qword ptr [rbx + 8], 3", None, "backend error sub-tag 3"),
    (0x3D48A60, "mov qword ptr [rbx], 2", None, "backend error tag 2"),
    (0x3D48A69, "mov qword ptr [rbx], 0", None, "absent tag 0"),
    (0x3D48A98, "mov eax, 1", None, "found tag 1"),
    (0x3D48A9D, "mov qword ptr [rbx], rax", None, "tag 2 or 1"),
    (0x3D48AA3, "call qword ptr [rip + 0x279d70f]", 0x64E61B8, "release"),
    # storage read 0x3d48700
    (0x3D48709, "mov rbx, rdi", None, "result pointer"),
    (0x3D48716, "call 0x3d47d20", None, "key builder"),
    (0x3D48743, "call 0x3d9e820", None, "key view"),
    (0x3D4876C, "call 0x3d5e960", None, "backend get"),
    (0x3D48779, "neg rcx", None, "first word"),
    (0x3D4877C, "jno 0x3d487d4", None, "error unless the first word is i64::MIN"),
    (0x3D4877E, "cmp dword ptr [rsp + 0x38], 1", None, "present iff low dword 1"),
    (0x3D48798, "call qword ptr [rip + 0x279da12]", 0x64E61B0, "value bytes"),
    (0x3D487A8, "call 0x3d48180", None, "storage decoder"),
    (0x3D487AD, "mov rax, qword ptr [rsp]", None, "decoder tag"),
    (0x3D487BF, "movups xmmword ptr [rbx + 8], xmm0", None, "decoder payload copy"),
    (0x3D487C3, "inc rax", None, "decoder tag + 1"),
    (0x3D487C6, "mov qword ptr [rbx], rax", None, "tag 1 or 2"),
    (0x3D487CC, "call qword ptr [rip + 0x279d9e6]", 0x64E61B8, "release"),
    (0x3D487D9, "mov qword ptr [rbx + 8], 3", None, "backend error sub-tag 3"),
    (0x3D487E9, "mov qword ptr [rbx], 2", None, "backend error tag 2"),
    (0x3D487F2, "mov qword ptr [rbx], 0", None, "absent tag 0"),
    # account decoder 0x3d48330
    (0x3D48344, "mov rbx, rdi", None, "result pointer"),
    (0x3D4837B, "call 0x3262b90", None, "account codec"),
    (0x3D48380, "cmp dword ptr [rsp + 0x78], 1", None, "codec error iff low dword 1"),
    (0x3D483B5, "call 0x4303530", None, "hex of the value bytes"),
    (0x3D483F0, "call qword ptr [rip + 0x27972f2]", 0x64DF6E8, "format"),
    (0x3D48429, "lea rcx, [rip - 0x358ba60]", 0x7BC9D0, "error-kind jump table"),
    (0x3D48472, "movups xmmword ptr [rbx + 8], xmm0", None, "decoded payload"),
    (0x3D48476, "xor eax, eax", None, "tag 0"),
    (0x3D48491, "mov qword ptr [rbx + 8], 4", None, "decode error sub-tag 4"),
    (0x3D48499, "mov eax, 1", None, "tag 1"),
    (0x3D4849E, "mov qword ptr [rbx], rax", None, "tag 0 or 1"),
    # storage decoder 0x3d48180
    (0x3D48194, "mov rbx, rdi", None, "result pointer"),
    (0x3D481D1, "call 0x3151e90", None, "storage codec"),
    (0x3D481D6, "cmp dword ptr [rsp + 0x80], 1", None, "codec error iff low dword 1"),
    (0x3D4820E, "call 0x4303530", None, "hex of the value bytes"),
    (0x3D48249, "call qword ptr [rip + 0x2797499]", 0x64DF6E8, "format"),
    (0x3D48282, "lea rcx, [rip - 0x358b8d5]", 0x7BC9B4, "error-kind jump table"),
    (0x3D482AE, "movups xmmword ptr [rbx + 8], xmm0", None, "decoded value"),
    (0x3D482B2, "xor eax, eax", None, "tag 0"),
    (0x3D482CD, "mov qword ptr [rbx + 8], 4", None, "decode error sub-tag 4"),
    (0x3D482D5, "mov eax, 1", None, "tag 1"),
    (0x3D482DA, "mov qword ptr [rbx], rax", None, "tag 0 or 1"),
    # consumers: folding reads and loader 0x433bcf0
    (0x43C89D4, "call 0x3d48970", None, "fold: account read"),
    (0x43C89DE, "cmp rax, 2", None, "fold: account error"),
    (0x43C8A1D, "test rax, rax", None, "fold: account absent"),
    (0x43C8A5E, "call 0x3d48700", None, "fold: storage read"),
    (0x43C8A67, "cmp rax, 2", None, "fold: storage error"),
    (0x43C8AB3, "test al, 1", None, "fold: odd storage tag found"),
    (0x43C8AD4, "call qword ptr [rax]", None, "fold: account sub-tag 2 boxed drop"),
    (0x43C8AE5, "call qword ptr [rax]", None, "fold: storage sub-tag 2 boxed drop"),
    (0x43C8FA8, "call 0x3d48970", None, "basic: account read"),
    (0x43C8FB5, "cmp rax, 2", None, "basic: account error"),
    (0x43C902D, "cmp eax, 1", None, "basic: low dword 1 found"),
    (0x43C9075, "call qword ptr [rax]", None, "basic: sub-tag 2 boxed drop"),
    (0x433BFD7, "call 0x3d48970", None, "loader B: account read"),
    (0x433C075, "call 0x3d48970", None, "loader B: account read (second arm)"),
    (0x433C105, "call 0x3d48700", None, "loader B: storage read"),
]
# injected into a copy: each must break the scan of its function
SCAN_CONTROLS = [
    (0x3D48970, 0x3D489E9, "4889c1", "488903", "extra tag store"),
    (0x3D48700, 0x3D48776, "4889c1", "488903", "extra tag store"),
    (0x3D48330, 0x3D4833E, "4989d6", "488903", "extra tag store"),
    (0x3D48180, 0x3D4818E, "4989d6", "488903", "extra tag store"),
    (0x3D48970, 0x3D489E9, "4889c1", "4889c3", "extra write of rbx"),
    (0x3D48700, 0x3D48776, "4889c1", "4889df", "rbx copied to rdi"),
    (0x3D48330, 0x3D4833E, "4989d6", "4889d8", "rbx copied to rax"),
]
RBX = (cx.X86_REG_RBX, cx.X86_REG_EBX, cx.X86_REG_BX, cx.X86_REG_BL, cx.X86_REG_BH)


def require(condition, label):
    if not condition:
        raise ValueError(label)


def decoder(detail=True):
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = detail
    return cs


def decode(blob, image, va):
    o = image.offset(va)
    row = next(decoder().disasm(bytes(blob[o:o + 16]), va, 1), None)
    require(row is not None, "decode %#x" % va)
    return row


def rip_target(row):
    for op in row.operands:
        if op.type == cx.X86_OP_MEM and op.mem.base == cx.X86_REG_RIP:
            return row.address + row.size + op.mem.disp
    return None


def check_insn(blob, image, va, text, target):
    row = decode(blob, image, va)
    require("%s %s" % (row.mnemonic, row.op_str) == text, "%#x is %r" % (va, text))
    require(rip_target(row) == target, "%#x names %s" % (va, target and hex(target)))
    return row.size


def rows(blob, image, start, end):
    out = list(decoder().disasm(bytes(blob[image.offset(start):image.offset(end)]), start))
    require(out and out[-1].address + out[-1].size == end, "%#x..%#x decodes to its end" % (start, end))
    return out


def scan(blob, image, fn):
    """Stores overlapping the tag word, writes of rbx and other uses of rbx in one read or decoder."""
    stores, writes, reads = set(), set(), set()
    for row in rows(blob, image, fn, READS[fn]):
        for op in row.operands:
            if op.type == cx.X86_OP_REG and op.reg in RBX:
                if op.access & capstone.CS_AC_WRITE:
                    writes.add(row.address)
                if op.access & capstone.CS_AC_READ:
                    reads.add(row.address)
            elif op.type == cx.X86_OP_MEM and op.mem.base in RBX:
                if row.mnemonic == "lea":
                    reads.add(row.address)
                elif op.access & capstone.CS_AC_WRITE and op.mem.disp < 8 and op.mem.disp + op.size > 0:
                    stores.add(row.address)
            elif op.type == cx.X86_OP_MEM and op.mem.index in RBX:
                reads.add(row.address)
    require(stores == TAG_STORES[fn], "%#x tag-word stores %s" % (fn, sorted(map(hex, stores))))
    require(writes == RBX_WRITES[fn], "%#x writes of rbx %s" % (fn, sorted(map(hex, writes))))
    require(reads == RBX_READS[fn], "%#x other uses of rbx %s" % (fn, sorted(map(hex, reads))))


def check_alias(blob, image):
    """`lea rax, [rbx + 8]` (0x3d48a2b): until the tag store, rax is only redefined by the two tag
    immediates and every store through it lies at or above rbx + 8."""
    for row in rows(blob, image, 0x3D48A2B, 0x3D48A9D)[1:]:
        for op in row.operands:
            if op.type == cx.X86_OP_MEM and op.mem.base == cx.X86_REG_RAX:
                require(op.mem.disp >= 0, "store below the alias at %#x" % row.address)
            if op.type == cx.X86_OP_REG and op.reg in (cx.X86_REG_RAX, cx.X86_REG_EAX) and op.access & capstone.CS_AC_WRITE:
                require(row.address in (0x3D48A44, 0x3D48A98), "alias redefined at %#x" % row.address)


def check_tables(blob, image):
    for table, targets in TABLES.items():
        raw = struct.unpack_from("<7i", blob, image.offset(table))
        require(tuple(table + v for v in raw) == targets, "jump table %#x" % table)


def check_template(blob, image):
    va, text = TEMPLATE
    require(bytes(blob[image.offset(va):image.offset(va) + 6]).hex() == text, "format template at %#x" % va)


def check_binary(image):
    for start, end in {**READS, **CONSUMERS}.items():
        require(image.exact_fde(start) == (start, end), "FDE %#x..%#x" % (start, end))
    for va in LEAVES:
        require(image.exact_fde(va)[0] == va, "leaf FDE %#x" % va)
    rel = image.relative()
    for slot, target in RELOCATIONS.items():
        require(rel.get(slot) == target, "relocation %#x -> %#x" % (slot, target))
    blob = image.blob
    sizes = {va: check_insn(blob, image, va, text, target) for va, text, target, _ in INSNS}
    check_tables(blob, image)
    check_template(blob, image)
    for fn in READS:
        scan(blob, image, fn)
    check_alias(blob, image)
    rejected = 0
    for va, text, target, label in INSNS:
        copy = bytearray(blob)
        copy[image.offset(va) + sizes[va] - 1] ^= 0x01
        try:
            check_insn(copy, image, va, text, target)
        except (ValueError, StopIteration):
            rejected += 1
            continue
        raise ValueError("corruption accepted: " + label)
    for table in TABLES:
        for k in range(7):
            copy = bytearray(blob)
            copy[image.offset(table) + 4 * k] ^= 0x04
            try:
                check_tables(copy, image)
            except ValueError:
                rejected += 1
                continue
            raise ValueError("jump-table corruption accepted: %#x[%d]" % (table, k))
    copy = bytearray(blob)
    copy[image.offset(TEMPLATE[0]) + 2] ^= 0x01
    try:
        check_template(copy, image)
        raise RuntimeError("template corruption accepted")
    except ValueError:
        rejected += 1
    for fn, va, old, new, label in SCAN_CONTROLS:
        copy = bytearray(blob)
        o = image.offset(va)
        require(bytes(copy[o:o + 3]).hex() == old, "scan control anchor %#x" % va)
        copy[o:o + 3] = bytes.fromhex(new)
        try:
            scan(copy, image, fn)
        except ValueError:
            rejected += 1
            continue
        raise ValueError("scan accepted %s at %#x" % (label, va))
    copy = bytearray(blob)
    o = image.offset(0x3D48A3D)
    require(bytes(copy[o:o + 4]).hex() == "0f114810", "alias control anchor: movups [rax + 0x10], xmm1")
    copy[o + 3] = 0xF8   # movups [rax - 8], xmm1: a store reaching the tag word
    try:
        check_alias(copy, image)
        raise RuntimeError("alias corruption accepted")
    except ValueError:
        rejected += 1
    return {"fdes": len(READS) + len(CONSUMERS), "leaf_fdes": len(LEAVES), "relocations": len(RELOCATIONS),
            "instructions": len(INSNS), "table_entries": 14, "scanned": len(READS),
            "corruptions_rejected": rejected}


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check_emulation(image):
    emulate = load(HERE / "emulate.py", "re11_state_read_tags_emulate")
    texts, stats = emulate.build(image=image)
    for name, text in texts.items():
        require((emulate.TESTS / name).read_text() == text, name + " equals the regenerated emulation")
    controls = emulate.run_controls()
    env = emulate.Env(image)
    emulate.run_all(env)
    seen = env.m.seen
    unexecuted = {}
    for fn, end in {**READS, **CONSUMERS}.items():
        addresses = {r.address for r in rows(image.blob, image, fn, end)}
        missing = addresses - seen
        if fn in PADS:
            require(missing == {a for a in addresses if a >= PADS[fn]}, "%#x: only the landing pads are unexecuted" % fn)
        else:
            require(missing == BOXED[fn], "%#x: only the boxed-drop arms are unexecuted" % fn)
        unexecuted["%#x" % fn] = "%d/%d executed" % (len(addresses) - len(missing), len(addresses))
    stats["executed"] = unexecuted
    return stats, len(controls)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--binary-only", action="store_true")
    args = parser.parse_args()
    image = X.load_image()
    result = {"sha256": X.SHA256, "binary": check_binary(image)}
    if not args.binary_only:
        result["emulation"], result["emulation_controls_rejected"] = check_emulation(image)
    for key, value in result.items():
        print(key, value)


if __name__ == "__main__":
    try:
        main()
    except ValueError as error:
        print("verify: " + str(error), file=sys.stderr)
        sys.exit(1)
