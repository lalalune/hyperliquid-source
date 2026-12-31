#!/usr/bin/env python3
"""RE-010 #3925: every caller of the node #115 vault move core 0x44ae810 and the context it receives.

Static only. Re-derives each claim of README.md from the pinned ELF through the ELF views and the linear decoder of
tools/x86_115.py: digest, exact FDE extents, relocations, byte censuses of every reference to the move core and to
the two inner vault-transfer chains, the panic Location sequences of the bodies, the stack frames that carry the
context pointer, the context words built at each call site, and raw-byte witnesses. The binary is never executed.
Every run also applies corruption controls to in-memory copies of the image and requires each control to be
detected by its check family. Without --write the result must equal records.json; --write regenerates it.
Standard library only.

    python3 research/work-items/RE-010-node115-vault-move-core-callers/verify.py [--write]
"""

import argparse
import json
import pathlib
import re
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import SHA256, Image, decode_range, load_image  # noqa: E402

RECORDS = HERE / "records.json"

MOVE, SLOT_MOVE = 0x44AE810, 0x64E7BB0          # vault move core (vaults-move-core-115)
CREATE, SLOT_CREATE = 0x44AE320, 0x64E7B90      # create-vault initial deposit (RE-001-node115-vault-create-context)
LIST_GET, SLOT_LIST = 0x446B3F0, 0x64E6AD8      # checked element address of a 0x510-stride list
HOOK, SLOT_HOOK = 0x51FB310, 0x64EBC18          # event collector (RE-010-claim-rewards-path-115)
WITHDRAW, SLOT_WITHDRAW = 0x44812B0, 0x64E7BB8  # the callee arm 44 reaches after negating the amount
USERS, SLOT_USERS = 0x369A210, 0x64E6498        # borrow-lend user row lookup (RE-004-bole-user-reply-115)
AMOUNT, BOLE = 0x44A9430, 0x3694920             # vault amount helper and its borrow-lend term
CREATE_OWNER = 0x2C3D6A0
BODIES = {"arm44": 0x2C3F5E0, "inner_a": 0x5594F60, "inner_b": 0x55988F0}
WRAPPERS = {"dex_a": 0x558F390, "dex_b": 0x55931C0, "action_a": 0x532F980, "action_b": 0x532FA40}
SLOTS = {SLOT_MOVE: MOVE, SLOT_CREATE: CREATE, SLOT_LIST: LIST_GET, SLOT_HOOK: HOOK, SLOT_WITHDRAW: WITHDRAW,
         SLOT_USERS: USERS}
FDES = {
    0x2C3F5E0: 0x2C41707, 0x5594F60: 0x5597261, 0x55988F0: 0x559AC09, MOVE: 0x44AF2E1, CREATE: 0x44AE805,
    CREATE_OWNER: 0x2C3E8AE, 0x558F390: 0x558F9D7, 0x55931C0: 0x5593807, 0x532F980: 0x532FA38,
    0x532FA40: 0x532FAF8, LIST_GET: 0x446B461, HOOK: 0x51FB49A, WITHDRAW: 0x4481374, AMOUNT: 0x44A97AF,
    0x5512E10: 0x551361E, 0x55FAA80: 0x55FBB49, 0x5501340: 0x5501B4E, 0x55F99B0: 0x55FAA79,
}
# Every reference expected by the censuses (instruction VAs). Anything else in .text is a failure.
MOVE_SITES = (0x2C40022, 0x44AE5AD, 0x5595A4B, 0x5599395)
CHAIN_CALLERS = {
    0x5594F60: (0x558F4EA, 0x558F5BF, 0x558F700),
    0x55988F0: (0x559331A, 0x55933EF, 0x5593530),
    0x558F390: (0x532F9CF,),
    0x55931C0: (0x532FA8F,),
    0x532F980: (0x5513464, 0x55FAEF4),
    0x532FA40: (0x5501994, 0x55F9E24),
}
NTL_683 = ("l1/src/qtys/impl_ntl.rs", 683, 1)

# Raw-byte witnesses (VA, bytes, objdump -M intel reading). Each must also be a decoded instruction boundary.
WITNESSES = (
    # arm 44 vault-transfer body 0x2c3f5e0
    (0x2C3F5EA, "4881ec48050000", "sub rsp,0x548"),
    (0x2C3F5F1, "4889d5", "mov rbp,rdx"),
    (0x2C3F5FC, "488b4158", "mov rax,QWORD PTR [rcx+0x58]"),
    (0x2C3F600, "48ffc0", "inc rax"),
    (0x2C3F603, "48c7c2ffffffff", "mov rdx,0xffffffffffffffff"),
    (0x2C3F60A, "480f45d0", "cmovne rdx,rax"),
    (0x2C3F60E, "48895158", "mov QWORD PTR [rcx+0x58],rdx"),
    (0x2C3F63A, "488b4500", "mov rax,QWORD PTR [rbp+0x0]"),
    (0x2C3F63E, "4889442478", "mov QWORD PTR [rsp+0x78],rax"),
    (0x2C3F68B, "488b81a0420000", "mov rax,QWORD PTR [rcx+0x42a0]"),
    (0x2C3F69A, "48894c2418", "mov QWORD PTR [rsp+0x18],rcx"),
    (0x2C3FF45, "498dbc24c0070000", "lea rdi,[r12+0x7c0]"),
    (0x2C3FF4D, "31f6", "xor esi,esi"),
    (0x2C3FF4F, "ff15836b8a03", "call QWORD PTR [rip+0x38a6b83] # 64e6ad8"),
    (0x2C3FF6F, "f644247001", "test BYTE PTR [rsp+0x70],0x1"),
    (0x2C3FF74, "0f847f020000", "je 2c401f9"),
    (0x2C3FF7A, "498d8c2480000000", "lea rcx,[r12+0x80]"),
    (0x2C3FF82, "498d942470060000", "lea rdx,[r12+0x670]"),
    (0x2C3FF8A, "48898424a0030000", "mov QWORD PTR [rsp+0x3a0],rax"),
    (0x2C3FF92, "48898c24a8030000", "mov QWORD PTR [rsp+0x3a8],rcx"),
    (0x2C3FF9A, "48899424b0030000", "mov QWORD PTR [rsp+0x3b0],rdx"),
    (0x2C3FFEE, "488d8424a0030000", "lea rax,[rsp+0x3a0]"),
    (0x2C3FFF6, "48890424", "mov QWORD PTR [rsp],rax"),
    (0x2C40017, "4c8b6c2478", "mov r13,QWORD PTR [rsp+0x78]"),
    (0x2C4001C, "4c89e9", "mov rcx,r13"),
    (0x2C4001F, "4531c9", "xor r9d,r9d"),
    (0x2C40022, "ff15887b8a03", "call QWORD PTR [rip+0x38a7b88] # 64e7bb0"),
    # inner body A 0x5594f60 (reached from 0x532f980 through 0x558f390)
    (0x5594F6A, "4881ecc8040000", "sub rsp,0x4c8"),
    (0x5594F71, "4889d5", "mov rbp,rdx"),
    (0x5594F7C, "488b4158", "mov rax,QWORD PTR [rcx+0x58]"),
    (0x5594F80, "48ffc0", "inc rax"),
    (0x5594F83, "48c7c2ffffffff", "mov rdx,0xffffffffffffffff"),
    (0x5594F8A, "480f45d0", "cmovne rdx,rax"),
    (0x5594F8E, "48895158", "mov QWORD PTR [rcx+0x58],rdx"),
    (0x5594FBD, "488b4500", "mov rax,QWORD PTR [rbp+0x0]"),
    (0x5594FC1, "48898424b0000000", "mov QWORD PTR [rsp+0xb0],rax"),
    (0x5595014, "488b81104e0000", "mov rax,QWORD PTR [rcx+0x4e10]"),
    (0x5595023, "48894c2420", "mov QWORD PTR [rsp+0x20],rcx"),
    (0x5595971, "498dbc2430130000", "lea rdi,[r12+0x1330]"),
    (0x5595979, "31f6", "xor esi,esi"),
    (0x559597B, "ff155711f500", "call QWORD PTR [rip+0xf51157] # 64e6ad8"),
    (0x559599E, "f684242001000001", "test BYTE PTR [rsp+0x120],0x1"),
    (0x55959A6, "0f8485020000", "je 5595c31"),
    (0x55959AC, "498d8c2480000000", "lea rcx,[r12+0x80]"),
    (0x55959B4, "498d942470060000", "lea rdx,[r12+0x670]"),
    (0x55959BC, "4889442460", "mov QWORD PTR [rsp+0x60],rax"),
    (0x55959C1, "48894c2468", "mov QWORD PTR [rsp+0x68],rcx"),
    (0x55959C6, "4889542470", "mov QWORD PTR [rsp+0x70],rdx"),
    (0x5595A17, "488d442460", "lea rax,[rsp+0x60]"),
    (0x5595A1C, "48890424", "mov QWORD PTR [rsp],rax"),
    (0x5595A20, "488dbc2490020000", "lea rdi,[rsp+0x290]"),
    (0x5595A3D, "4c8bac24b0000000", "mov r13,QWORD PTR [rsp+0xb0]"),
    (0x5595A45, "4c89e9", "mov rcx,r13"),
    (0x5595A48, "4531c9", "xor r9d,r9d"),
    (0x5595A4B, "ff155f21f500", "call QWORD PTR [rip+0xf5215f] # 64e7bb0"),
    (0x5595FA7, "498dbc24c0070000", "lea rdi,[r12+0x7c0]"),
    (0x5595FAF, "488d742460", "lea rsi,[rsp+0x60]"),
    (0x5595FC4, "4c8d842490020000", "lea r8,[rsp+0x290]"),
    (0x5595FCC, "ff15465cf500", "call QWORD PTR [rip+0xf55c46] # 64ebc18"),
    # inner body B 0x55988f0 (reached from 0x532fa40 through 0x55931c0)
    (0x55988FA, "4881ec38050000", "sub rsp,0x538"),
    (0x5598901, "4889d5", "mov rbp,rdx"),
    (0x559890C, "488b4158", "mov rax,QWORD PTR [rcx+0x58]"),
    (0x5598910, "48ffc0", "inc rax"),
    (0x5598913, "48c7c2ffffffff", "mov rdx,0xffffffffffffffff"),
    (0x559891A, "480f45d0", "cmovne rdx,rax"),
    (0x559891E, "48895158", "mov QWORD PTR [rcx+0x58],rdx"),
    (0x559894A, "488b4500", "mov rax,QWORD PTR [rbp+0x0]"),
    (0x559894E, "4889442478", "mov QWORD PTR [rsp+0x78],rax"),
    (0x559899E, "488b81a0420000", "mov rax,QWORD PTR [rcx+0x42a0]"),
    (0x55989AD, "48894c2418", "mov QWORD PTR [rsp+0x18],rcx"),
    (0x55992B5, "498dbc24c0070000", "lea rdi,[r12+0x7c0]"),
    (0x55992BD, "31f6", "xor esi,esi"),
    (0x55992BF, "ff1513d8f400", "call QWORD PTR [rip+0xf4d813] # 64e6ad8"),
    (0x55992DF, "f68424d800000001", "test BYTE PTR [rsp+0xd8],0x1"),
    (0x55992E7, "0f847f020000", "je 559956c"),
    (0x55992ED, "498d8c2480000000", "lea rcx,[r12+0x80]"),
    (0x55992F5, "498d942470060000", "lea rdx,[r12+0x670]"),
    (0x55992FD, "48898424f0010000", "mov QWORD PTR [rsp+0x1f0],rax"),
    (0x5599305, "48898c24f8010000", "mov QWORD PTR [rsp+0x1f8],rcx"),
    (0x559930D, "4889942400020000", "mov QWORD PTR [rsp+0x200],rdx"),
    (0x5599361, "488d8424f0010000", "lea rax,[rsp+0x1f0]"),
    (0x5599369, "48890424", "mov QWORD PTR [rsp],rax"),
    (0x559938A, "4c8b6c2478", "mov r13,QWORD PTR [rsp+0x78]"),
    (0x559938F, "4c89e9", "mov rcx,r13"),
    (0x5599392, "4531c9", "xor r9d,r9d"),
    (0x5599395, "ff1515e8f400", "call QWORD PTR [rip+0xf4e815] # 64e7bb0"),
    # create-vault owner 0x2c3d6a0 -> 0x44ae320 -> move core
    (0x2C3DB64, "4989ef", "mov r15,rbp"),
    (0x2C3DB6E, "418b4768", "mov eax,DWORD PTR [r15+0x68]"),
    (0x2C3DB72, "89842450020000", "mov DWORD PTR [rsp+0x250],eax"),
    (0x2C3DB79, "498b4760", "mov rax,QWORD PTR [r15+0x60]"),
    (0x2C3DB7D, "4889842448020000", "mov QWORD PTR [rsp+0x248],rax"),
    (0x2C3DB85, "4983bfd007000000", "cmp QWORD PTR [r15+0x7d0],0x0"),
    (0x2C3DB8D, "0f84030b0000", "je 2c3e696"),
    (0x2C3DB93, "4d8bb7c8070000", "mov r14,QWORD PTR [r15+0x7c8]"),
    (0x2C3DBA4, "488d9c2410030000", "lea rbx,[rsp+0x310]"),
    (0x2C3DBB4, "498d8780000000", "lea rax,[r15+0x80]"),
    (0x2C3DBBB, "498d8f70060000", "lea rcx,[r15+0x670]"),
    (0x2C3DBC2, "4c89b42410030000", "mov QWORD PTR [rsp+0x310],r14"),
    (0x2C3DBCA, "4889842418030000", "mov QWORD PTR [rsp+0x318],rax"),
    (0x2C3DBD2, "48898c2420030000", "mov QWORD PTR [rsp+0x320],rcx"),
    (0x2C3DC0F, "488d842448020000", "lea rax,[rsp+0x248]"),
    (0x2C3DC3C, "53", "push rbx"),
    (0x2C3DC3D, "50", "push rax"),
    (0x2C3DC3E, "ff154c9f8a03", "call QWORD PTR [rip+0x38a9f4c] # 64e7b90"),
    (0x2C3DC44, "4883c410", "add rsp,0x10"),
    (0x44AE32A, "4881ece8020000", "sub rsp,0x2e8"),
    (0x44AE498, "4c8b9c2428030000", "mov r11,QWORD PTR [rsp+0x328]"),
    (0x44AE58A, "4c891c24", "mov QWORD PTR [rsp],r11"),
    (0x44AE5A7, "41b901000000", "mov r9d,0x1"),
    (0x44AE5AD, "ff15fd950302", "call QWORD PTR [rip+0x20395fd] # 64e7bb0"),
    # list element helper behind slot 0x64e6ad8
    (0x446B3F5, "483b7710", "cmp rsi,QWORD PTR [rdi+0x10]"),
    (0x446B3F9, "7322", "jae 446b41d"),
    (0x446B3FB, "4869de10050000", "imul rbx,rsi,0x510"),
    (0x446B402, "48035f08", "add rbx,QWORD PTR [rdi+0x8]"),
    (0x446B414, "4889d8", "mov rax,rbx"),
    # move core: the first stack argument is copied and handed to the amount helper
    (0x44AE81A, "4881ecf8000000", "sub rsp,0xf8"),
    (0x44AE8C0, "488b842430010000", "mov rax,QWORD PTR [rsp+0x130]"),
    (0x44AE8C8, "4c8b30", "mov r14,QWORD PTR [rax]"),
    (0x44AE8CB, "488b4808", "mov rcx,QWORD PTR [rax+0x8]"),
    (0x44AE8CF, "488b4010", "mov rax,QWORD PTR [rax+0x10]"),
    (0x44AE8FC, "488dbc2480000000", "lea rdi,[rsp+0x80]"),
    (0x44AE909, "e822abffff", "call 44a9430"),
    # amount helper: the third context word reaches the borrow-lend user lookup and, at +0x58, 0x3694920
    (0x44A95BF, "4d8b7610", "mov r14,QWORD PTR [r14+0x10]"),
    (0x44A95DA, "ff15b8ce0302", "call QWORD PTR [rip+0x203ceb8] # 64e6498"),
    (0x44A9671, "4983c658", "add r14,0x58"),
    (0x44A9687, "e894b21eff", "call 3694920"),
)
DECODED = (MOVE, CREATE, CREATE_OWNER, LIST_GET, AMOUNT) + tuple(BODIES.values())


class Fail(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Fail(message)


def frame(image, start):
    """Pushes, frame size and every rsp-changing instruction of one decoded body (no others may exist)."""
    rows = decode_range(image, *image.exact_fde(start))
    changes, pushes, size = [], 0, None
    for index, row in enumerate(rows):
        data = row.data
        core = data[1:] if data[0] in (0x40, 0x41) else data
        if 0x50 <= core[0] <= 0x5F or data[:3] in (b"\x48\x81\xec", b"\x48\x83\xec", b"\x48\x81\xc4",
                                                    b"\x48\x83\xc4") or data == b"\xc3":
            changes.append(row)
        if index == pushes and 0x50 <= core[0] <= 0x57:
            pushes += 1
        if size is None and data[:3] == b"\x48\x81\xec":
            size = struct.unpack_from("<I", data, 3)[0]
    return rows, changes, pushes, size


def stack_argument(displacement, pushes, size):
    """Index of the caller's stack argument read at [rsp+displacement] after the prologue, or None."""
    offset = displacement - size - 8 * pushes - 8
    return offset // 8 if offset >= 0 and offset % 8 == 0 else None


def rip_target(image, va):
    """Slot of a `call qword [rip+disp32]` witness."""
    data = image.blob[image.offset(va):image.offset(va) + 6]
    require(data[:2] == b"\xff\x15", "not a rip-relative call at %#x" % va)
    return va + 6 + struct.unpack_from("<i", data, 2)[0]


def disp32(image, va, prefix):
    data = image.blob[image.offset(va):image.offset(va) + len(prefix) + 4]
    require(data[:len(prefix)] == prefix, "unexpected encoding at %#x: %s" % (va, data.hex()))
    return struct.unpack_from("<i", data, len(prefix))[0]


def disp8(image, va, prefix):
    data = image.blob[image.offset(va):image.offset(va) + len(prefix) + 1]
    require(data[:len(prefix)] == prefix, "unexpected encoding at %#x: %s" % (va, data.hex()))
    return data[len(prefix)]


def check_fdes(image):
    facts = {}
    for start, end in sorted(FDES.items()):
        got = image.exact_fde(start)
        require(got == (start, end), "FDE %#x is %s" % (start, got))
        facts["%#x" % start] = "%#x (%d bytes)" % (end, end - start)
    return facts


def check_relocations(image):
    relative = image.relative()
    facts = {}
    for slot, target in sorted(SLOTS.items()):
        require(relative.get(slot) == target, "RELATIVE %#x -> %s" % (slot, relative.get(slot)))
        facts["%#x" % slot] = "%#x" % target
    return facts


RIP_MODRM = re.compile(b"[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]")  # mod 00, r/m 101: [rip+disp32]


def census(image):
    """References in .text to every census target, in one byte-wise pass per form: rel32 call/jmp (e8/e9),
    [rip+disp32] operands (the ModRM byte, assuming no immediate follows the displacement, so this covers call,
    jmp, mov, lea and cmp-with-register forms), plus RELATIVE relocation addends. A byte scan can alias operand
    bytes as opcodes; the expectations fix every hit, so any alias would surface as a failure."""
    cached = getattr(image, "census_cache", None)
    if cached is not None:
        return cached
    targets = {SLOT_MOVE, MOVE, *CHAIN_CALLERS}
    out = {target: {"rel32": [], "rip": [], "relative": []} for target in targets}
    base, text = image.text_bytes()
    limit = len(text) - 5
    for match in re.finditer(b"[\xe8\xe9]", text):
        at = match.start()
        if at <= limit:
            target = base + at + 5 + struct.unpack_from("<i", text, at + 1)[0]
            if target in out:
                out[target]["rel32"].append(base + at)
    for match in RIP_MODRM.finditer(text):
        at = match.start()
        if 2 <= at <= limit:
            target = base + at + 5 + struct.unpack_from("<i", text, at + 1)[0]
            if target in out:
                out[target]["rip"].append((base + at, text[at - 2:at + 1].hex()))
    for slot, addend in image.relative().items():
        if addend in out:
            out[addend]["relative"].append(slot)
    for row in out.values():
        row["relative"].sort()
    image.census_cache = out
    return out


def check_move_census(image):
    found = census(image)
    slot, core = found[SLOT_MOVE], found[MOVE]
    sites = [va - 1 for va, raw in slot["rip"] if raw.endswith("ff15")]
    require(sites == list(MOVE_SITES), "call sites through %#x: %s" % (SLOT_MOVE, [hex(v) for v in sites]))
    require(len(slot["rip"]) == len(sites), "other [rip] references to %#x: %s" % (SLOT_MOVE, slot["rip"]))
    require(not slot["rel32"], "rel32 references to the slot %#x" % SLOT_MOVE)
    require(not core["rel32"] and not core["rip"], "direct references to %#x" % MOVE)
    require(core["relative"] == [SLOT_MOVE], "RELATIVE addends equal to %#x: %s" % (MOVE, core["relative"]))
    facts = {}
    for va in sites:
        start, end = image.fde(va)
        facts["%#x" % va] = "call [rip] in FDE %#x..%#x" % (start, end)
    facts["rel32 or [rip] references to 0x44ae810"] = 0
    facts["RELATIVE slots holding 0x44ae810"] = ["%#x" % s for s in core["relative"]]
    return facts


def check_chains(image):
    found = census(image)
    facts = {}
    for target, expected in sorted(CHAIN_CALLERS.items()):
        rel32, rip, relative = found[target]["rel32"], found[target]["rip"], found[target]["relative"]
        require(rel32 == list(expected), "rel32 callers of %#x: %s" % (target, [hex(v) for v in rel32]))
        require(not rip and not relative, "%#x is address-taken: [rip] %s relative %s" % (target, rip, relative))
        rows = []
        for va in rel32:
            data = image.blob[image.offset(va):image.offset(va) + 1]
            start, _ = image.fde(va)
            rows.append("%#x %s in %#x" % (va, "call" if data == b"\xe8" else "jmp", start))
        facts["%#x" % target] = rows
    return facts


def locations(image, start):
    rows = decode_range(image, *image.exact_fde(start))
    relative = image.relative()
    ro, rodata = image.named[".data.rel.ro"], image.named[".rodata"]
    out = []
    for row in rows:
        data = row.data
        if len(data) != 7 or data[0] not in (0x48, 0x4C) or data[1] != 0x8D or data[2] & 0xC7 != 0x05:
            continue
        slot = row.next + struct.unpack_from("<i", data, 3)[0]
        if not ro["address"] <= slot < ro["address"] + ro["size"] or slot not in relative:
            continue
        if not rodata["address"] <= relative[slot] < rodata["address"] + rodata["size"]:
            continue
        path, line, column = image.location(slot, relative)
        if path.endswith(".rs"):
            out.append((row.va, slot, path, line, column))
    return out


def check_locations(image):
    seqs = {name: locations(image, start) for name, start in {**BODIES, **WRAPPERS}.items()}
    plain = {name: [row[2:] for row in rows] for name, rows in seqs.items()}
    shared = [row for row in plain["arm44"]]
    require(NTL_683 not in shared, "arm 44 loads impl_ntl.rs:683")
    for name in ("inner_a", "inner_b"):
        require(plain[name].count(NTL_683) == 3, "%s impl_ntl.rs:683 count" % name)
        require([row for row in plain[name] if row != NTL_683] == shared, "%s Location order differs" % name)
    for name in ("action_a", "action_b"):
        require(plain[name] == [("l1/src/action/vault_transfer.rs", 27, 18)], "%s Locations" % name)
    require(seqs["action_a"][0][1] == seqs["action_b"][0][1], "the two action wrappers use different records")
    for name in ("dex_a", "dex_b"):
        require(plain[name] == [("library/std/src/sync/once.rs", 219, 20),
                                ("l1/src/dex_registry/clearinghouses.rs", 11, 29)], "%s Locations" % name)
    return {name: ["%#x -> %#x %s:%d:%d" % row for row in rows] for name, rows in seqs.items()}


def check_frames(image):
    facts = {}
    for name, start in (("move core", MOVE), ("create-vault", CREATE), *BODIES.items()):
        _, changes, pushes, size = frame(image, start)
        epilogue = [row for row in changes if row.va > start + 0x20]
        require(pushes == 6 and len(changes) == 15 and len(epilogue) == 8,
                "%s changes rsp outside one prologue and one epilogue" % name)
        facts[name] = "6 pushes, sub rsp,%#x, no other rsp change before the epilogue" % size
    _, _, pushes, size = frame(image, MOVE)
    ctx = disp32(image, 0x44AE8C0, b"\x48\x8b\x84\x24")
    require(stack_argument(ctx, pushes, size) == 0, "0x44ae8c0 does not read the first stack argument")
    facts["0x44ae8c0 [rsp+%#x]" % ctx] = "first stack argument of the move core"
    _, _, pushes, size = frame(image, CREATE)
    r11 = disp32(image, 0x44AE498, b"\x4c\x8b\x9c\x24")
    require(stack_argument(r11, pushes, size) == 1, "0x44ae498 does not read the second stack argument")
    facts["0x44ae498 [rsp+%#x]" % r11] = "second stack argument of 0x44ae320, stored to [rsp] at 0x44ae58a"
    _, changes, _, _ = frame(image, CREATE_OWNER)
    extra = [row.va for row in changes if row.va not in (0x2C3DC3C, 0x2C3DC3D, 0x2C3DC44)]
    require(len(changes) == 18 and len(extra) == 15, "create owner rsp changes")
    facts["0x2c3d6a0"] = "push rbx; push rax at 0x2c3dc3c..0x2c3dc3d, add rsp,0x10 at 0x2c3dc44 (call 0x2c3dc3e)"
    return facts


def rsp_slot(image, va, short, long):
    """Displacement of an [rsp+disp8] or [rsp+disp32] operand with the given 4-byte encodings."""
    head = image.blob[image.offset(va):image.offset(va) + 4]
    return disp8(image, va, short) if head == short else disp32(image, va, long)


def transfer_context(image, expected, spill, amount_load, list_lea, list_call, flag, ctx1, ctx2, stores, ctx_lea,
                     amount, r9, call):
    base_slot = disp8(image, spill, b"\x48\x89\x4c\x24")  # mov [rsp+S],rcx: the fourth argument
    require(image.blob[image.offset(amount_load):image.offset(amount_load) + 4] == b"\x48\x8b\x45\x00",
            "amount load at %#x is not mov rax,[rbp+0]" % amount_load)
    amount_slot = rsp_slot(image, amount_load + 4, b"\x48\x89\x44\x24", b"\x48\x89\x84\x24")
    require(rsp_slot(image, amount, b"\x4c\x8b\x6c\x24", b"\x4c\x8b\xac\x24") == amount_slot,
            "the move-core amount is not the prologue's [rbp+0] slot")
    after = image.offset(amount) + (5 if image.blob[image.offset(amount) + 2] == 0x6C else 8)
    require(image.blob[after:after + 3] == b"\x4c\x89\xe9", "rcx is not set from r13")
    test = image.blob[image.offset(flag):image.offset(flag) + 2]
    flag_slot = (disp8(image, flag, b"\xf6\x44\x24") if test == b"\xf6\x44"
                 else disp32(image, flag, b"\xf6\x84\x24"))
    list_disp = disp32(image, list_lea, b"\x49\x8d\xbc\x24")
    require(image.blob[image.offset(list_lea) + 8:image.offset(list_lea) + 10] == b"\x31\xf6", "index not 0")
    require(SLOTS.get(rip_target(image, list_call)) == LIST_GET, "list call at %#x" % list_call)
    one = disp32(image, ctx1, b"\x49\x8d\x8c\x24")
    two = disp32(image, ctx2, b"\x49\x8d\x94\x24")
    prefix = (b"\x48\x89\x84\x24", b"\x48\x89\x8c\x24", b"\x48\x89\x94\x24")
    short = (b"\x48\x89\x44\x24", b"\x48\x89\x4c\x24", b"\x48\x89\x54\x24")
    slots = []
    for va, long_form, short_form in zip(stores, prefix, short):
        head = image.blob[image.offset(va):image.offset(va) + 4]
        slots.append(disp32(image, va, long_form) if head == long_form else disp8(image, va, short_form))
    require(slots[1] == slots[0] + 8 and slots[2] == slots[0] + 16, "context words are not contiguous")
    head = image.blob[image.offset(ctx_lea):image.offset(ctx_lea) + 4]
    pointer = (disp32(image, ctx_lea, b"\x48\x8d\x84\x24") if head == b"\x48\x8d\x84\x24"
               else disp8(image, ctx_lea, b"\x48\x8d\x44\x24"))
    require(pointer == slots[0], "[rsp] is not the context address")
    require(image.blob[image.offset(ctx_lea) + len(head) + (4 if head == b"\x48\x8d\x84\x24" else 1):][:4]
            == b"\x48\x89\x04\x24", "context address not stored to [rsp]")
    require(image.blob[image.offset(r9):image.offset(r9) + 3] == b"\x45\x31\xc9", "r9d is not zeroed")
    require(SLOTS.get(rip_target(image, call)) == MOVE, "call at %#x is not the move core" % call)
    require((list_disp, one, two) == expected, "context words %s != %s" % ((list_disp, one, two), expected))
    return {"base": "4th argument rcx, spilled to [rsp+%#x]" % base_slot,
            "ctx0": "0x446b3f0(base+%#x, 0) = &list[0]" % list_disp, "ctx1": "base+%#x" % one,
            "ctx2": "base+%#x" % two, "context at": "[rsp+%#x], passed as [rsp]" % slots[0],
            "flag": "bit 0 of [rsp+%#x]; when clear the je branches past this call" % flag_slot, "r9d": 0,
            "amount": "rcx = qword [rdx] of the 3rd argument, via [rsp+%#x]" % amount_slot}


def check_contexts(image):
    # Per site: expected (list, ctx1, ctx2) displacements, then the VAs of the base spill, the [rbp+0] amount load,
    # list LEA, list call, flag test, two context LEAs, three context stores, context LEA, amount load, r9d, call.
    sites = {
        "arm44": ((0x7C0, 0x80, 0x670), 0x2C3F69A, 0x2C3F63A, 0x2C3FF45, 0x2C3FF4F, 0x2C3FF6F, 0x2C3FF7A, 0x2C3FF82,
                  (0x2C3FF8A, 0x2C3FF92, 0x2C3FF9A), 0x2C3FFEE, 0x2C40017, 0x2C4001F, 0x2C40022),
        "inner_a": ((0x1330, 0x80, 0x670), 0x5595023, 0x5594FBD, 0x5595971, 0x559597B, 0x559599E, 0x55959AC,
                    0x55959B4, (0x55959BC, 0x55959C1, 0x55959C6), 0x5595A17, 0x5595A3D, 0x5595A48, 0x5595A4B),
        "inner_b": ((0x7C0, 0x80, 0x670), 0x55989AD, 0x559894A, 0x55992B5, 0x55992BF, 0x55992DF, 0x55992ED,
                    0x55992F5, (0x55992FD, 0x5599305, 0x559930D), 0x5599361, 0x559938A, 0x5599392, 0x5599395),
    }
    facts = {name: transfer_context(image, *row) for name, row in sites.items()}
    # Straight-line entry: six pushes, sub rsp, mov rbp,rdx, mov [rsp+d32],rdi, then
    # mov rax,[rcx+0x58]; inc rax; mov rdx,-1; cmovne rdx,rax; mov [rcx+0x58],rdx (saturating +1).
    entry = re.compile(rb"\x55\x41\x57\x41\x56\x41\x55\x41\x54\x53\x48\x81\xec(....)\x48\x89\xd5\x48\x89\xbc\x24....",
                       re.DOTALL)
    for name, start in BODIES.items():
        head = image.blob[image.offset(start):image.offset(start) + 64]
        match = entry.match(head)
        require(match is not None, "%s entry sequence" % name)
        tail = head[match.end():match.end() + 22]
        require(tail == bytes.fromhex("488b415848ffc048c7c2ffffffff480f45d048895158"), "%s +0x58 update" % name)
        store = start + match.end() + 18
        facts[name]["first non-stack write"] = ("%#x: base+0x58 = saturating_add(base+0x58, 1), before any branch"
                                                % store)
    # 0x446b3f0: element i of the list at rdi is [rdi+8] + i*0x510 when i < [rdi+0x10].
    require(disp8(image, 0x446B3F5, b"\x48\x3b\x77") == 0x10 and disp8(image, 0x446B402, b"\x48\x03\x5f") == 8,
            "list layout")
    require(struct.unpack_from("<I", image.blob, image.offset(0x446B3FB) + 3)[0] == 0x510, "list stride")
    # Create-vault: element 0 inlined from the same list words, then two pushes put the context second.
    length = disp32(image, 0x2C3DB85, b"\x49\x83\xbf")
    pointer = disp32(image, 0x2C3DB93, b"\x4d\x8b\xb7")
    one = disp32(image, 0x2C3DBB4, b"\x49\x8d\x87")
    two = disp32(image, 0x2C3DBBB, b"\x49\x8d\x8f")
    ctx = disp32(image, 0x2C3DBA4, b"\x48\x8d\x9c\x24")
    stores = [disp32(image, va, p) for va, p in ((0x2C3DBC2, b"\x4c\x89\xb4\x24"), (0x2C3DBCA, b"\x48\x89\x84\x24"),
                                                (0x2C3DBD2, b"\x48\x89\x8c\x24"))]
    require(stores == [ctx, ctx + 8, ctx + 16], "create context words")
    require(SLOTS.get(rip_target(image, 0x2C3DC3E)) == CREATE and SLOTS.get(rip_target(image, 0x44AE5AD)) == MOVE,
            "create call chain")
    require(image.blob[image.offset(0x44AE5A7):image.offset(0x44AE5A7) + 6] == b"\x41\xb9\x01\x00\x00\x00", "r9d")
    require((length, pointer, one, two) == (0x7D0, 0x7C8, 0x80, 0x670), "create path context words")
    facts["create"] = {"list": "[base+%#x] when [base+%#x] != 0 (element 0 of the list at base+%#x)"
                       % (pointer, length, pointer - 8), "ctx1": "base+%#x" % one, "ctx2": "base+%#x" % two,
                       "context at": "[rsp+%#x], second stack argument of 0x44ae320" % ctx, "r9d": 1}
    hook = rip_target(image, 0x5595FCC)
    require(SLOTS.get(hook) == HOOK and disp32(image, 0x5595FA7, b"\x49\x8d\xbc\x24") == 0x7C0, "inner_a hook")
    facts["inner_a after the move"] = "0x51fb310(base+0x7c0, &context, ..., &move result) via %#x" % hook
    for name, clock in (("arm44", 0x2C3F68B), ("inner_a", 0x5595014), ("inner_b", 0x559899E)):
        facts[name]["clock"] = "base+%#x" % disp32(image, clock, b"\x48\x8b\x81")
    shifts = {disp32(image, 0x5595971, b"\x49\x8d\xbc\x24") - disp32(image, 0x2C3FF45, b"\x49\x8d\xbc\x24"),
              disp32(image, 0x5595014, b"\x48\x8b\x81") - disp32(image, 0x2C3F68B, b"\x48\x8b\x81")}
    require(shifts == {0xB70}, "inner_a offsets do not share one shift: %s" % shifts)
    facts["inner_a shift"] = "list and clock both +0xb70; +0x58, +0x80 and +0x670 unchanged"
    return facts


def check_witnesses(image):
    boundaries = set()
    for start in DECODED:
        boundaries.update(row.va for row in decode_range(image, *image.exact_fde(start)))
    for va, raw, _ in WITNESSES:
        got = image.blob[image.offset(va):image.offset(va) + len(raw) // 2].hex()
        require(got == raw, "witness %#x: %s != %s" % (va, got, raw))
        start, _ = image.fde(va)
        if start in DECODED:
            require(va in boundaries, "witness %#x is not an instruction boundary" % va)
    return {"witnesses": len(WITNESSES), "on decoded boundaries": sum(1 for w in WITNESSES if w[0] in boundaries)}


FAMILIES = (("fdes", check_fdes), ("relocations", check_relocations), ("move_core_census", check_move_census),
            ("chains", check_chains), ("locations", check_locations), ("frames", check_frames),
            ("contexts", check_contexts), ("witnesses", check_witnesses))


def run(image, only=None):
    facts, failures = {}, {}
    for name, check in FAMILIES:
        if only and name not in only:
            continue
        try:
            facts[name] = check(image)
        except Fail as error:
            failures[name] = str(error)
    return facts, failures


def patched(image, edits):
    blob = bytearray(image.blob)
    for va, data in edits:
        blob[image.offset(va):image.offset(va) + len(data)] = data
    return Image(bytes(blob))


def first_relative_entry(image):
    rela = image.named[".rela.dyn"]
    for at in range(rela["offset"], rela["offset"] + rela["size"], 24):
        if struct.unpack_from("<Q", image.blob, at + 8)[0] & 0xFFFFFFFF == 8:
            return at
    raise Fail("no RELATIVE entry")


def controls(image):
    """Each edit must be detected by its own family (other families may fail too)."""
    extra_call = b"\xff\x15" + struct.pack("<i", SLOT_MOVE - (0x532FA38 + 6))
    edits = {
        "extra call through 0x64e7bb0 in padding 0x532fa38": ("move_core_census", [(0x532FA38, extra_call)]),
        "ctx[2] displacement 0x670 -> 0x678 at 0x55992f5": ("contexts", [(0x55992F9, b"\x78")]),
        "Location 0x64aa3f8 line 314 -> 315": ("locations", [(0x64AA3F8 + 16, struct.pack("<I", 315))]),
        "move core frame sub rsp,0xf8 -> 0x100": ("frames", [(0x44AE81D, struct.pack("<I", 0x100))]),
        "r9d at 0x5599392 xor -> mov r9b,1": ("witnesses", [(0x5599392, b"\x41\xb1\x01")]),
        "list call at 0x55992bf -> slot 0x64e7bb8": ("contexts", [(0x55992C1, struct.pack(
            "<i", SLOT_WITHDRAW - (0x55992BF + 6)))]),
    }
    out = {}
    for name, (family, patch) in edits.items():
        _, failures = run(patched(image, patch), only={family})
        require(family in failures, "control not detected: %s" % name)
        out[name] = {"family": family, "detected": failures[family]}
    # A RELATIVE relocation whose addend names an inner body makes it address-taken.
    blob = bytearray(image.blob)
    struct.pack_into("<q", blob, first_relative_entry(image) + 16, BODIES["inner_b"])
    _, failures = run(Image(bytes(blob)), only={"chains"})
    require("chains" in failures, "control not detected: RELATIVE addend")
    out["first RELATIVE addend -> 0x55988f0"] = {"family": "chains", "detected": failures["chains"]}
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help="regenerate records.json")
    args = parser.parse_args(argv)
    image = load_image(ROOT / "artifacts" / "node" / "115" / "hl-node", SHA256)
    facts, failures = run(image)
    if failures:
        raise SystemExit("checks failed: %s" % json.dumps(failures, indent=1, sort_keys=True))
    records = {"target": {"path": "artifacts/node/115/hl-node", "sha256": SHA256}, "facts": facts,
               "controls": controls(image)}
    text = json.dumps(records, indent=2, sort_keys=True) + "\n"
    if args.write:
        RECORDS.write_text(text)
    elif RECORDS.read_text() != text:
        raise SystemExit("records.json differs from the re-derived facts; rerun with --write and review the diff")
    print("ok: %d witnesses, %d move-core sites, %d chain targets, %d controls detected"
          % (len(WITNESSES), len(MOVE_SITES), len(CHAIN_CALLERS), len(records["controls"])))


if __name__ == "__main__":
    main()
