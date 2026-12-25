# SPDX-License-Identifier: MIT
"""Read the #115 Context completion branches and array exhaustion defaults."""
from bisect import bisect_left
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import sys

import capstone

sys.path.insert(0, "tools")
from abci_binary_context115 import classify_context
from elf_index import sections
from fde_extents import parse_cie

if not __debug__:
    raise SystemExit("assertions required")
target = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
image = Path("artifacts/node/115/hl-node").read_bytes()
assert sha256(image).hexdigest() == target
print("Linux x86-64 #115", target)
all_sections = sections(image)
sec = {s["name"]: s for s in all_sections}
hdr = sec[".eh_frame_hdr"]["offset"]
frames, text = sec[".eh_frame"], sec[".text"]
assert hdr == sec[".eh_frame_hdr"]["address"] and frames["address"] == frames["offset"]
assert image[hdr:hdr+4] == bytes.fromhex("011b033b")
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def word(at):
    return unpack_from("<i", image, at)[0]


def body(start):
    # PC-relative unwind table of this artifact, as in the checkpoint packet.
    i = bisect_left(range(word(hdr+8)), start, key=lambda k: hdr + word(hdr+12+k*8))
    row = hdr + 12 + i*8
    assert hdr + word(row) == start
    fde = hdr + word(row+4)
    cie = fde + 4 - word(fde+4)
    assert frames["offset"] <= cie < fde < frames["offset"] + frames["size"]
    assert parse_cie(image, cie, cie+8, cie+4+word(cie), 0, 0)["fde_encoding"] == 0x1b
    assert fde + 8 + word(fde+8) == start
    end = start + word(fde+12)
    assert text["address"] <= start < end <= text["address"] + text["size"]
    offset = text["offset"] + start - text["address"]
    raw = image[offset:offset+end-start]
    ins = list(md.disasm(raw, start))
    assert ins[-1].address + ins[-1].size == end
    print(f"FDE {fde:#x} {start:#x}..{end:#x}", sha256(raw).hexdigest())
    return ins


def rip(ins):
    assert ins.mnemonic == "lea" and "[rip " in ins.op_str
    return ins.address + ins.size + ins.disp


def ro(va, n):
    s = sec[".rodata"]
    assert s["address"] <= va <= va+n <= s["address"]+s["size"]
    at = va - s["address"] + s["offset"]
    return image[at:at+n]


fields = ("hardfork_height", "hardfork", "height", "tx_index", "round", "time",
          "prev_time", "next_oid", "next_lid", "next_twap_id", "system_nonce",
          "use_system_nonce", "mac")
ctx = body(0x30d1c60)
ops = {ins.address: ins for ins in ctx}
for i, name in list(enumerate(fields)) + [(0, "initial_height"), (4, "consensus_round")]:
    assert classify_context(image, all_sections, name.encode()) == i
    table = 0x68ac4c
    va = table + unpack_from("<i", ro(table+4*i, 4))[0]
    assert va in ops
    print("dispatch", i, name, hex(va))

# Identify all missing-field formatting sites by template and actual name bytes.
missing = []
template = b"\x0fmissing field `\xc0\x01`\x00"
assert ro(0x4325c4, len(template)) == template
for i, ins in enumerate(ctx):
    if ins.mnemonic != "lea" or "[rip " not in ins.op_str or rip(ins) != 0x4325c4:
        continue
    ref, length, call, error = ctx[i-7], ctx[i-5], ctx[i+3], ctx[i+6]
    assert length.op_str.startswith("qword ptr [rsp + 0x38], ")
    key = ro(rip(ref), length.operands[1].imm).decode("ascii")
    assert call.mnemonic == "call" and call.operands[0].imm == 0x3046740
    assert ctx[i+5].op_str == "al, 9"
    assert error.mnemonic == "jne" and error.operands[0].imm == 0x30d3792
    missing.append(fields.index(key))
    print("missing", key, f"ref={ref.address:#x} template={ins.address:#x} call={call.address:#x}")
assert missing == [0, 2, 5, 6, 7, 8]

# The helper for slots 7, 8 and 9 is shared. Check what each caller does
# with the same exhausted result, and check the last three distinct helpers.
helpers = {
    0x3043ef0: 0x3043f3e, 0x3040770: 0x30407be,
    0x3040cb0: 0x3040cfe, 0x3044cd0: 0x3044d1e,
}
for start in (*helpers, 0x30410d0):
    ops.update((ins.address, ins) for ins in body(start))
formatter = body(0x3046740)
assert [ins.address for ins in formatter if ins.mnemonic == "ret"] == [0x30467cb]
assert not any(ins.mnemonic.startswith("j") for ins in formatter if 0x30467a3 <= ins.address <= 0x30467cb)
ops.update((ins.address, ins) for ins in formatter)

expect = {
    # On normal return the missing-field formatter writes tag 6. All six
    # tag != 9 continuations reach the Context error result with tag 2.
    0x304674e: "mov rbx, rdi", 0x3046763: "jmp 0x30467a3",
    0x30467bd: "mov byte ptr [rbx], 6", 0x30d37ac: "jmp 0x30d2d33",
    0x30d2d41: "jmp 0x30d3c25", 0x30d3c3e: "mov qword ptr [rbx], 2",
    0x30d2f54: "test byte ptr [rsp + 0x128], 1", 0x30d2f8c: "test byte ptr [rsp + 0x100], 1",
    0x30d3156: "test ebp, ebp", 0x30d315e: "test r12d, r12d",
    0x30d3167: "test byte ptr [rsp + 0x120], 1", 0x30d3175: "test byte ptr [rsp + 0x118], 1",
    0x30d1e42: "test r15d, r15d", 0x30d1e45: "je 0x30d322b",
    0x30d32cd: "cmp r15d, 1", 0x30d32d1: "je 0x30d3376",
    0x30d32f3: "cmp r15d, 2", 0x30d32f7: "je 0x30d3376",
    0x30d3834: "cmp r15d, 3", 0x30d3838: "je 0x30d39e8",
    0x30d3858: "cmp r15d, 4", 0x30d385c: "je 0x30d39e8",
    0x30d388b: "cmp r15d, 5", 0x30d388f: "je 0x30d39e8",
    0x30d323e: "xor esi, esi", 0x30d3240: "jmp 0x30d338e",
    0x30d3389: "mov esi, 2", 0x30d39fb: "mov esi, 5", 0x30d3a00: "jmp 0x30d338e",
    0x30d393c: "cmp dword ptr [rsp + 0x10], 1",
    0x30d3970: "cmp dword ptr [rsp + 0x10], 1",
    0x30d39a4: "cmp byte ptr [rsp + 0x10], 0",
    0x30d3b6e: "cmp byte ptr [rsp + 0x10], 0",
    0x30d3bc5: "mov eax, dword ptr [rsp + 0x38]", 0x30d3bd0: "test eax, eax",
    0x30d2f64: "je 0x30d37b1", 0x30d37b7: "jmp 0x30d30a3",
    0x30d2f94: "jne 0x30d3134", 0x30d2f9a: "jmp 0x30d345d",
    0x30d3158: "je 0x30d34e9", 0x30d3161: "je 0x30d3591",
    0x30d316f: "je 0x30d3637", 0x30d317d: "je 0x30d36e0",
    0x30d2f00: "cmove rdi, rax", 0x30d2f14: "cmove rcx, rax",
    0x30d2f30: "cmove rcx, rax", 0x30d2f34: "and r13b, 1",
    0x30d2f48: "cmove rdx, rax", 0x30d2f7c: "cmove rcx, rax",
    0x30d2f88: "cmove rdx, rax", 0x30d313f: "cmp rax, 2",
    0x30d3149: "cmovne r15, rax", 0x30d314d: "cmovne r14, qword ptr [rsp + 0x1b8]",
    0x30d31ba: "mov qword ptr [rbx + 0x28], rax",
    0x30d31fe: "mov dword ptr [rbx + 0x60], ebp",
    0x30d3209: "mov qword ptr [rbx + 0x64], rax",
    0x30d389a: "lea eax, [r15 - 6]", 0x30d389e: "mov dword ptr [rsp + 0x38], eax",
    0x30d38aa: "call 0x3d4f3c0", 0x30d38e6: "call 0x30410d0",
    0x30d390d: "je 0x30d3db9", 0x30d3dcc: "mov esi, 6",
    0x30d392a: "call 0x3043ef0", 0x30d3941: "jne 0x30d3dd6", 0x30d3de9: "mov esi, 7",
    0x30d395e: "call 0x3043ef0", 0x30d3975: "jne 0x30d3e02", 0x30d3e15: "mov esi, 8",
    0x30d3dd1: "jmp 0x30d338e", 0x30d3dee: "jmp 0x30d338e", 0x30d3e1a: "jmp 0x30d338e",
    0x30d338e: "call 0x2f7fe90",
    0x30d3992: "call 0x3043ef0", 0x30d39a9: "je 0x30d3b46",
    0x30d3b46: "mov qword ptr [rsp + 0x110], 0",
    0x30d3b5c: "call 0x3040770", 0x30d3b73: "je 0x30d3b84",
    0x30d3b84: "mov qword ptr [rsp + 0x108], 0",
    0x30d3b9a: "call 0x3040cb0", 0x30d3ba4: "movzx ebp, byte ptr [rsp + 9]",
    0x30d3bb7: "call 0x3044cd0", 0x30d3bd2: "je 0x30d3c5a",
    0x30d3c62: "cmovne rax, qword ptr [rsp + 0x18]", 0x30d3c68: "and bpl, 1",
    0x30d3d58: "movups xmmword ptr [rbx + 0x60], xmm0",
}
for start, empty in {**helpers, 0x30410d0: 0x3041128}.items():
    expect[start+8] = "mov eax, dword ptr [rsi + 8]"
    expect[start+13] = f"je {empty:#x}"
    expect[start+15] = "dec eax"
    expect[start+17] = "mov dword ptr [rsi + 8], eax"
    if start == 0x30410d0:
        expect[empty] = "mov dword ptr [rbx + 4], 0"
        expect[empty+7] = "mov byte ptr [rbx], 9"
    elif start == 0x3040cb0:
        expect[empty] = "mov word ptr [rbx], 0x209"
    else:
        expect[empty] = "mov qword ptr [rbx + 8], 0"
        expect[empty+8] = "mov byte ptr [rbx], 9"


def check(code):
    for va, wanted in expect.items():
        got = code[va].mnemonic + " " + code[va].op_str
        assert got == wanted, (hex(va), got, wanted)


check(ops)
for va in sorted(expect):
    print(f"{va:#x} {ops[va].bytes.hex():<22} {expect[va]}")
controls = [0x30467bd, 0x3041128, 0x30d2f64, 0x30d2f94, 0x30d3158, 0x30d3161, 0x30d316f, 0x30d317d,
            0x30d3975, 0x30d39a9, 0x30d3b73, 0x30d3bd2, *helpers.values()]
for va in controls:
    raw = bytearray(ops[va].bytes)
    raw[-1] ^= 1
    changed = next(md.disasm(raw, va))
    try:
        check({**ops, va: changed})
    except AssertionError:
        continue
    raise ValueError(f"undetected control at {va:#x}")
print("PASS", len(expect), "selected instructions,", len(controls), "mutations caught")
print("Context map required", missing, "accepted subsets", 2**(13-len(missing)))
print("Context sequence accepted prefixes", list(range(max(missing)+1, 14)))
