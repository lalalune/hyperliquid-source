# SPDX-License-Identifier: MIT
"""Static fee-field witnesses for the Linux x86-64 #115 RPC JSON writers."""
import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone as cs

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from fde_extents import eh_frame_records

ITEM = "RE-011-node115-i11361-feecaps-writer"
TARGET = "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# The exclusive ends are checked against actual FDEs, independent of the seed TSV.
ENDS = {
    0x22f2f70: 0x22f30c8, 0x29fcd50: 0x29fcefc, 0x2b41450: 0x2b414b6,
    0x260bf60: 0x260c196, 0x260aba0: 0x260adae, 0x299e250: 0x299e40b,
    0x25a4460: 0x25a4563, 0x255bc60: 0x255bd35, 0x22e0590: 0x22e084c,
    0x299df00: 0x299e067, 0x22d9da0: 0x22da78f, 0x22b32a0: 0x22b3895,
    0x2330df0: 0x233105d, 0x2330b30: 0x2330def, 0x2330840: 0x2330b2f,
    0x2331060: 0x233126d, 0x2330450: 0x2330835, 0x2988400: 0x29886c0,
    0x2961fa0: 0x29620da, 0x298a150: 0x298a369, 0x2989880: 0x2989ac6,
    0x2989ad0: 0x2989ff5, 0x2989610: 0x298987f, 0x250e2a0: 0x250e3f6,
    0x250e8f0: 0x250ea55, 0x262d690: 0x262d7e0, 0x262d460: 0x262d5bf,
    0x2595980: 0x2595afa, 0x29fcce0: 0x29fcd44, 0x29fcf00: 0x29fcfa4,
    0x25bf160: 0x25bf287, 0x1680500: 0x16806c0, 0x167e9d0: 0x167eec1,
    0x1686260: 0x16862b4, 0x2b414c0: 0x2b41526, 0x2b41530: 0x2b41587,
}
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True
MEMCPY = "call qword ptr [@64df508]"
WRITE = "call 0x22f2f70"
STRING = "call 0x25bf160"


class Mismatch(Exception):
    pass


def equal(where, got, want):
    if got != want:
        raise Mismatch(f"{where}: got {got!r}, expected {want!r}")


def open_image():
    global image, sec
    image = (ROOT / TARGET).read_bytes()
    record, = [r for r in json.loads((ROOT / "provenance/artifacts.json").read_text())["files"]
               if r["path"] == TARGET]
    equal("provenance", (record["size"], record["sha256"]), (len(image), SHA))
    equal("SHA-256", hashlib.sha256(image).hexdigest(), SHA)
    print(ITEM, "Linux x86-64 #115", TARGET, SHA)
    print(f"python3 -B research/work-items/{ITEM}/verify.py")
    print("Python", sys.version.split()[0], "Capstone", cs.__version__, "x86-64 Intel ELF VA")
    rows = sections(image)
    sec = {s["name"]: s for s in rows}
    cies, fdes = eh_frame_records(image, rows)
    selected = [r for r in fdes if r["start"] in ENDS]
    equal("FDEs", sorted((r["start"], r["end"]) for r in selected), sorted(ENDS.items()))
    for r in sorted(selected, key=lambda row: row["start"]):
        a, b = r["start"], r["end"]
        equal("PCREL sdata4", cies[r["cie"]]["fde_encoding"], 0x1b)
        body = read(".text", a, b-a)
        print(f"FDE {r['fde']:x} CIE {r['cie']:x} {a:x}..{b:x}", hashlib.sha256(body).hexdigest())
        instructions = list(MD.disasm(body, a))
        equal(f"decode {a:x}", sum(i.size for i in instructions), b-a)
        code.update((i.address, i) for i in instructions)
    slots = {0x64df6f0: 0x1680500, 0x64dfa00: 0x167e9d0, 0x64e13d8: 0x946dcc,
             0x644a798: 0x2b41450, 0x644a7f8: 0x2b414c0, 0x644a738: 0x2b41530, 0x64df508: "memcpy"}
    rela = sec[".rela.dyn"]
    found = {}
    for slot, info, val in struct.iter_unpack("<QQq", memoryview(image)[
            rela["offset"]:rela["offset"]+rela["size"]]):
        if slot not in slots:
            continue
        equal("unique slot", slot in found, False)
        if slot == 0x64df508:
            equal("GLOB_DAT", (info & 0xffffffff, val), (6, 0))
            name, = struct.unpack_from("<I", image, sec[".dynsym"]["offset"]+24*(info >> 32))
            start = sec[".dynstr"]["offset"] + name
            val = image[start:image.index(b"\0", start)].decode()
        else:
            equal("RELATIVE", info, 8)
        found[slot] = val
        print(f"RELA {slot:x} info={info:#x}", hex(val) if isinstance(val, int) else val)
    equal("bindings", found, slots)


def read(section, va, n):
    s = sec[section]
    offset = va - s["address"]
    equal(f"{section} {va:x}", 0 <= offset <= s["size"] - n, True)
    pos = s["offset"] + offset
    return image[pos:pos+n]


code, evidence, changes, summaries = {}, {}, {}, []


def data(a, expected):
    raw = changes.get(a, read(".rodata", a, len(expected)))
    equal(f"data {a:x}", raw, expected)
    evidence[a] = f"DATA {a:x} {raw.hex()} {raw!r}"


def seq(pc, pattern):
    """Match adjacent decoded operands. [@VA] resolves a RIP displacement."""
    for expected in pattern.split("|"):
        i = code[pc]
        operands = i.op_str
        if "[rip " in operands:
            base = pc + i.size + i.disp
            operands = operands[:operands.index("[rip ")] + f"[@{base:x}]"
        got = (i.mnemonic + " " + operands).rstrip()
        equal(f"{pc:x}", got, expected)
        evidence[pc] = f"{pc:x} {i.bytes.hex():<22} {got}"
        pc += i.size
    return pc


def replies():
    # Single result, including the reference and null alternatives.
    data(0x5f260a, b"jsonrpc")
    for a in (0x260bf9e, 0x260abde):
        seq(a, f"lea rdx, [@5f260a]|mov ecx, 7|mov rdi, rbx|{STRING}")
    data(0x5f2613, b"result")
    data(0x459f48, b"null")
    data(0x455730, (3).to_bytes(16, "little"))
    for a in (0x260c0d2, 0x260ad00):
        seq(a, f"lea rdx, [@5f2613]|mov ecx, 6|mov rdi, rbx|{STRING}")
    seq(0x260c108, "movdqa xmm0, xmmword ptr [r14]|pcmpeqb xmm0, xmmword ptr [@455730]|"
        "pmovmskb eax, xmm0|cmp eax, 0xffff|jne 0x260c124|mov r14, qword ptr [r14 + 0x10]|"
        "mov rax, qword ptr [r14]|mov rcx, qword ptr [r14 + 8]|xor rax, 2|or rax, rcx|"
        f"jne 0x260c14f|lea rsi, [@459f48]|mov edx, 4|mov rdi, rbx|{WRITE}")
    seq(0x260c14f, "mov rdi, r14|mov rsi, rbx|call 0x22e0590")
    # Populated block, transactions variant 0, nonempty vector.
    seq(0x260ad36, "mov rax, qword ptr [r14]|cmp rax, 3|jne 0x260ad46|"
        "mov r14, qword ptr [r14 + 8]|mov rax, qword ptr [r14]|"
        "cmp rax, 2|jne 0x260ad67|lea rsi, [@459f48]|mov edx, 4")
    seq(0x260ad67, "mov rdi, r14|mov rsi, rbx|call 0x299e250")
    data(0x601e53, b"transactions")
    seq(0x299e25a, "mov rbx, rdi")
    seq(0x299e340, "cmp dword ptr [rbx + 0x370], 2|je 0x299e36d|lea rcx, [rbx + 0x370]|"
        "lea rsi, [@601e53]|mov rdi, rsp|mov edx, 0xc|call 0x25a4460")
    seq(0x25a4472, "mov rbx, rcx")
    seq(0x25a44d6, "mov rax, qword ptr [rbx]|test rax, rax|je 0x25a44fb")
    seq(0x25a44fb, "add rbx, 8|mov rdi, r14|mov rsi, rbx|pop rbx|pop r12|pop r13|pop r14|"
        "pop r15|jmp 0x255bc60")
    seq(0x255bc6b, "mov r14, qword ptr [rsi + 8]|mov r15, qword ptr [rsi + 0x10]")
    seq(0x255bc8d, "test r15, r15|je 0x255bcfa|mov rdi, r14|mov rsi, rbx|call 0x22e0590|"
        "test rax, rax|jne 0x255bd15|imul r12, r15, 0x230|add r14, 0x230")
    seq(0x255bcda, "mov rdi, r14|mov rsi, rbx|call 0x22e0590|add r14, 0x230")

    seq(0x22e05a6, "mov r14, rdi|lea rsi, [rdi + 0x50]")
    seq(0x22e05c9, "lea rdi, [rsp + 0x90]|call 0x22b32a0")
    seq(0x22e06b0, f"mov rbx, qword ptr [rsp + 0x90]|lea rsi, [rsp + 0x98]|"
        f"lea rdi, [rsp + 0x2b0]|mov edx, 0x188|{MEMCPY}")
    seq(0x22e0728, f"lea rdi, [rsp + 0xc8]|lea rsi, [rsp + 0x2b0]|mov edx, 0x188|{MEMCPY}|"
        "lea r14, [rsp + 0xc0]|mov qword ptr [rsp + 0xc0], rbx")
    seq(0x22e0801, "lea rdi, [rsp + 0x90]|mov rsi, qword ptr [rsp + 0x38]|call 0x299df00")
    seq(0x299df0a, "mov rbx, rdi")
    seq(0x299df35, "lea rdi, [rbx + 0x30]|mov rsi, rsp|call 0x22d9da0|test rax, rax|je 0x299df4e")

    # Distinct, optional outer gasPrice. The pair of limits is never read here.
    for a in (0x22e0623, 0x22e067c):
        seq(a, "movzx r12d, byte ptr [r14]|test r12b, 1")
    seq(0x22e062b, "jne 0x22e0686")
    seq(0x22e0684, "je 0x22e062d")
    seq(0x22e0686, "mov rax, qword ptr [r14 + 0x10]|mov qword ptr [rsp + 8], rax|"
        "mov r13, qword ptr [r14 + 0x18]")
    seq(0x22e06e4, "lea rax, [rbx - 5]|cmp rax, -2|setae al|not r12b|or r12b, al|"
        "test r12b, 1|jne 0x22e0713|xorps xmm0, xmm0|test r13, r13|jne 0x22e0718|"
        "movaps xmmword ptr [rsp + 0x60], xmm0|mov r12d, 1|xor r13d, r13d|jmp 0x22e0723|"
        "xor r12d, r12d|jmp 0x22e0728|movaps xmmword ptr [rsp + 0x60], xmm0|mov r12d, 1|"
        "mov r15, qword ptr [rsp + 8]")
    seq(0x22e07c7, "mov qword ptr [rsp + 0x250], r12|mov qword ptr [rsp + 0x258], r15|"
        "mov qword ptr [rsp + 0x260], r13")
    data(0x459f2c, b"from")
    seq(0x299dfbf, "lea rsi, [@459f2c]|mov rdi, rsp|mov edx, 4|call 0x25b65a0|"
        "test rax, rax|jne 0x299df46|cmp qword ptr [rbx + 0x1c0], 0|"
        "je 0x299e00a|lea rcx, [rbx + 0x1c0]|lea rsi, [@459ac8]|mov rdi, rsp|mov edx, 8|"
        "call 0x2595980")
    seq(0x2595999, "mov r14, rcx")
    seq(0x2595a05, "cmp byte ptr [r14], 0|je 0x2595a77|add r14, 8|"
        "mov qword ptr [rsp + 0x118], 0|mov qword ptr [rsp + 8], r14|lea rax, [@29fcd50]|"
        "mov qword ptr [rsp + 0x10], rax|lea rsi, [@644a780]|lea rdx, [@6021e2]|"
        "lea rdi, [rsp + 0x18]|lea rcx, [rsp + 8]|call qword ptr [@64df6f0]|test al, al|"
        f"jne 0x2595ad5|mov rcx, qword ptr [rsp + 0x118]|lea rdx, [rsp + 0x18]|mov rdi, rbx|{STRING}")
    seq(0x29fcd57, "mov rdx, qword ptr [rdi + 0x10]|mov r8, qword ptr [rdi + 0x18]|"
        "mov rax, qword ptr [rdi + 8]|or rax, rdx|or rax, r8|je 0x29fce4c|"
        "mov rcx, qword ptr [rdi]|mov rax, qword ptr [rdi + 8]|or r8, rdx|je 0x29fce84")
    seq(0x29fce4c, "mov rax, qword ptr [rdi]|xor r9d, r9d|lea rcx, [@455d40]")
    seq(0x29fce84, "xor r9d, r9d|lea rdx, [@455d40]")
    seq(0x29fcebb, "neg r9|lea rdx, [@4790cd]|jmp 0x29fced4")
    seq(0x29fced4, "mov ecx, 2|mov rdi, rsi|mov esi, 1|call qword ptr [@64dfa00]")


def table(va, targets):
    raw = changes.get(va, read(".rodata", va, 20))
    actual = tuple(va + n for n in struct.unpack("<5i", raw))
    equal(f"jump table {va:x}", actual, targets)
    for pc in actual:
        equal(f"boundary {pc:x}", pc in code, True)
    evidence[va] = f"TABLE {va:x} {raw.hex()} -> " + " ".join(map(hex, actual))


def dispatch():
    clones = (0x22b32d7, 0x22b334c, 0x22b3309, 0x22b3322, 0x22b32f0)
    moves = (0x22d9dea, 0x22d9fd0, 0x22d9e9a, 0x22d9ef2, 0x22d9e42)
    arms = (0x22da045, 0x22da414, 0x22da1d2, 0x22da314, 0x22da0d6)
    table(0x5e939c, clones)
    table(0x5e95f8, moves)
    table(0x5e960c, arms)
    seq(0x22b32b1, "mov rax, qword ptr [rsi]|mov rcx, rax|sub rcx, 3|mov edx, 3|"
        "cmovae rdx, rcx|mov rbx, rdi|lea rcx, [@5e939c]|"
        "movsxd rdx, dword ptr [rcx + rdx*4]|add rdx, rcx|jmp rdx")
    lookup = "movsxd rax, dword ptr [rcx + rax*4]|add rax, rcx|jmp rax"
    seq(0x22d9db4, "mov rsi, rdi|lea rdi, [rsp + 0x140]|call 0x22b32a0|"
        "mov rax, qword ptr [rsp + 0x140]|sub rax, 3|mov r14d, 3|cmovb rax, r14|"
        f"lea rcx, [@5e95f8]|{lookup}")
    for t, clone, size in [(0, 0x2330df0, 0x100), (1, 0x2330b30, 0x110),
                           (2, 0x2330840, 0x120), (4, 0x2330450, 0x130)]:
        raw = t + 3
        seq(clones[t], f"add rsi, 0x10|lea rdi, [rbx + 0x10]|call {clone:#x}|"
            f"mov qword ptr [rbx], {raw}|jmp 0x22b3747")
        seq(moves[t], "lea rsi, [rsp + 0x150]|lea rdi, [rsp + 8]|mov r15, qword ptr [@64df508]|"
            f"mov edx, {size:#x}|call r15|mov qword ptr [rsp + 0x2d0], {raw}|"
            f"lea rdi, [rsp + 0x2d8]|mov rsi, rsp|mov edx, {size+8:#x}|call r15|"
            f"mov eax, {raw}|sub rax, 3|cmovb rax, r14|lea rcx, [@5e960c]|{lookup}")
    # Raw 0/1/2 select type 3. Check the two payload bases independently.
    seq(clones[3], "cmp eax, 2|mov r12, rsi|jne 0x22b3365|add rsi, 0x10|lea rdi, [rsp + 0xc0]|"
        "call 0x2331060|mov qword ptr [rsp + 0xb0], 2|jmp 0x22b3602")
    seq(0x22b3365, "add rsi, 0x50|lea rdi, [rsp + 0x1d0]|call 0x2331060")
    seq(0x22b3379, "cmp dword ptr [r12], 1|jne 0x22b3488")
    seq(0x22b342f, "mov r14d, 1|test rbp, rbp|je 0x22b3573")
    seq(0x22b347d, "mov r14d, 1|jmp 0x22b3588")
    seq(0x22b3573, "xor ebp, ebp|mov r13d, 1|jmp 0x22b3588")
    seq(0x22b3585, "xor r14d, r14d")
    seq(0x22b3588, f"lea rdi, [rsp + 0x100]|lea rsi, [rsp + 0x1d0]|mov edx, 0xd0|{MEMCPY}|"
        "mov qword ptr [rsp + 0xb0], r14")
    seq(0x22b36cd, "lea r14, [rsp + 0x1d0]|lea rsi, [rsp + 0xb0]|mov r15, qword ptr [@64df508]|"
        "mov edx, 0x120|mov rdi, r14|call r15")
    seq(0x22b3739, "mov edx, 0x190|mov rdi, rbx|mov rsi, r14|call r15")
    seq(moves[3], "lea rdi, [rsp + 0x2d0]|lea rsi, [rsp + 0x140]|mov edx, 0x190|"
        f"{MEMCPY}|mov rax, qword ptr [rsp + 0x2d0]|cmp rax, 8|jne 0x22da028")
    seq(0x22da028, "sub rax, 3|mov ecx, 3|cmovae rcx, rax|lea rax, [@5e960c]|"
        "movsxd rcx, dword ptr [rax + rcx*4]|add rcx, rax|jmp rcx")

    # Each second-stage arm sets a type slice and calls a specific writer.
    data(0x45a144, b"type")
    seq(arms[0], "lea rdi, [rsp + 0x2e0]")
    seq(arms[3], "lea rax, [rsp + 0x2d0]|mov qword ptr [rsp + 8], rax|mov qword ptr [rsp], 3")
    for t, off, copy, n in [(1, 0x68, 0x22da44e, 0xa0), (2, 0x78, 0x22da20c, 0xb0),
                            (4, 0x90, 0x22da113, 0xc0)]:
        seq(arms[t], "movabs r12, 0x8000000000000000|lea rsi, [rsp + 0x2e0]|"
            f"mov qword ptr [rsp], rsi|mov qword ptr [rsp + {off:#x}], r12")
        seq(copy, f"lea r15, [rsp + 0x140]|mov rsi, rsp|mov edx, {n:#x}|mov rdi, r15|{MEMCPY}")
    seq(0x22da348, "lea r15, [rsp + 0x140]|mov rsi, rsp|mov edx, 0x120|mov rdi, r15|"+MEMCPY)
    for t, (pc, writer) in enumerate([(0x22da083, 0x2988400), (0x22da4b0, 0x298a150),
                                      (0x22da26e, 0x2989880), (0x22da3aa, 0x2989ad0),
                                      (0x22da175, 0x2989610)]):
        base = 0x160 if not t else 0x20
        literal = 0x5eaa23 + 10*t
        data(literal, f"0x{t}".encode())
        args = "lea rsi, [rsp + 0x140]" if not t else "mov rsi, rsp|mov rdi, r15"
        seq(pc, f"lea rax, [@45a144]|mov qword ptr [rsp + {base:#x}], rax|"
            f"mov qword ptr [rsp + {base+8:#x}], 4|lea rax, [@{literal:x}]|"
            f"mov qword ptr [rsp + {base+16:#x}], rax|mov qword ptr [rsp + {base+24:#x}], 3|"
            f"mov qword ptr [rsp + {base+32:#x}], rbx|{args}|call {writer:#x}")
        # The type literal and writer must be in the selected table arm.
        equal(f"type {t} arm", arms[t] <= pc < min(a for a in (*arms, 0x22da500) if a > arms[t]), True)


def fee_copies():
    # Selected low/high limb loads, stores, and copy sizes inside the clones.
    for pc, src in [(0x2330dfe, "r14"), (0x2330b40, "r14"), (0x2330851, "r14"),
                    (0x2330461, "r14"), (0x2331071, "r15")]:
        seq(pc, f"mov {src}, rsi|mov rbx, rdi")
    seq(0x2330867, "mov r13, qword ptr [rsi + 0x40]|mov rbp, qword ptr [rsi + 0x48]|"
        "mov rax, qword ptr [rsi + 0x58]|mov qword ptr [rsp + 0x58], rax|mov r15, qword ptr [rsi + 0x50]")
    seq(0x2330904, "mov qword ptr [rsp + 0x120], r13|mov qword ptr [rsp + 0x128], rbp|"
        "mov qword ptr [rsp + 0x130], r15|mov rax, qword ptr [rsp + 0x58]|mov qword ptr [rsp + 0x138], rax")
    seq(0x233047f, "mov rax, qword ptr [rsi + 0x40]|mov qword ptr [rsp + 0x80], rax|"
        "mov rax, qword ptr [rsi + 0x48]|mov qword ptr [rsp + 0x78], rax|mov rbp, qword ptr [rsi + 0x58]|"
        "mov rax, qword ptr [rsi + 0x50]|mov qword ptr [rsp + 0x70], rax")
    seq(0x23305b5, "mov rax, qword ptr [rsp + 0x80]|mov qword ptr [rsp + 0x150], rax|"
        "mov rax, qword ptr [rsp + 0x78]|mov qword ptr [rsp + 0x158], rax|"
        "mov rax, qword ptr [rsp + 0x70]|mov qword ptr [rsp + 0x160], rax|mov qword ptr [rsp + 0x168], rbp")
    for load, store, off, tmp in [(0x233108c, 0x2331190, 0x40, "0x28"), (0x2331095, 0x2331187, 0x48, "8"),
                                  (0x23310a7, 0x23311a2, 0x50, "0x18"), (0x233109e, 0x2331199, 0x58, "0x10")]:
        seq(load, f"mov rax, qword ptr [rsi + {off:#x}]|mov qword ptr [rsp + {tmp}], rax")
        seq(store, f"mov rax, qword ptr [rsp + {tmp}]|mov qword ptr [rbx + {off:#x}], rax")
    seq(0x2330e18, "movaps xmm0, xmmword ptr [r14 + 0x30]|movaps xmmword ptr [rsp + 0xb0], xmm0")
    seq(0x2330e8f, "movaps xmm0, xmmword ptr [rsp + 0xb0]|movaps xmmword ptr [rsp + 0xf0], xmm0")
    seq(0x2330b52, "mov r15, qword ptr [rsi + 0x40]|mov r12, qword ptr [rsi + 0x48]")
    seq(0x2330bd8, "mov qword ptr [rsp + 0x110], r15|mov qword ptr [rsp + 0x118], r12")
    for a, base, size in [(0x2330f60, 0xc0, 0x90), (0x2330cf3, 0xd0, 0xa0),
                          (0x2330a2f, 0xe0, 0xb0), (0x233070b, 0x110, 0xc0)]:
        seq(a, f"lea rsi, [rsp + {base:#x}]|mov edx, {size:#x}|mov rdi, rbx|{MEMCPY}")


NAMES = {"nonce": 0x6018d4, "gas": 0x6018d9, "gasPrice": 0x459ac8,
         "maxFeePerGas": 0x6018e8, "maxPriorityFeePerGas": 0x6018f4}


def fields():
    for name, va in NAMES.items():
        data(va, name.encode())
    data(0x6018dc, b"to")
    # Borrowed base selection before the fee cluster.
    seq(0x2988414, "mov qword ptr [rsp + 0x58], rdi|mov qword ptr [rsp + 0x50], 2")
    seq(0x29884b0, f"lea rdi, [rsp + 0xe0]|lea rsi, [rsp + 0x50]|mov edx, 0x90|{MEMCPY}")
    seq(0x298852a, "lea rdi, [rsp + 0xe0]|lea rbx, [rsp + 8]|mov rsi, rbx|call 0x2961fa0")
    seq(0x2961faa, "mov rbx, rdi|mov rax, qword ptr [rdi]|cmp rax, 2|jne 0x2961fbd|"
        "mov rbx, qword ptr [rbx + 8]|mov rax, qword ptr [rbx]|mov qword ptr [rsp + 0x10], r14|"
        "test rax, rax|je 0x2961ff4")
    seq(0x2961fe7, "test rax, rax|je 0x2961ff4")
    for start, offset, skip in [(0x298a150, 0x68, 0x298a182),
                                (0x2989880, 0x78, 0x29898b2),
                                (0x2989610, 0x90, 0x2989645)]:
        seq(start+7, "mov rbx, rdi")
        seq(start+0x24, f"xor eax, eax|cmp rax, qword ptr [rbx + {offset:#x}]|mov r14, rbx|"
            f"jno {skip:#x}|mov r14, qword ptr [rbx]")
        seq(skip, "lea rax, [rsp + 8]|mov qword ptr [rsp + 0x10], rax")
    seq(0x2989ad7, "mov rbx, rdi")
    seq(0x2989af4, "mov rcx, qword ptr [rbx]|mov r14, rbx|cmp rcx, 3|jne 0x2989b07|"
        "mov r14, qword ptr [rbx + 8]|mov rcx, qword ptr [r14]|cmp rcx, 2|jne 0x2989b43")
    seq(0x2989b32, "test rax, rax|je 0x2989d35")
    seq(0x2989b72, "test rax, rax|jne 0x2989ece")
    seq(0x2989ece, "test rax, rax|jne 0x2989b3b")

    # Each row begins with the first instruction for nonce. Match every
    # instruction up to the next key, so a success-path skip cannot hide.
    for t, first, failure, offsets in [
            (0, 0x2961ff4, 0x2961fec, (0x60, 0x30, 0x68)),
            (1, 0x298a1bd, 0x298a1b5, (0x58, 0x40, 0x60)),
            (2, 0x29898ed, 0x29898e5, (0x68, 0x70, 0x40, 0x50)),
            (3, 0x2989d35, 0x2989b3b, (0x88, 0x90, 0x50, 0x60)),
            (3, 0x2989b7b, 0x2989ece, (0xc8, 0xd0, 0x90, 0xa0)),
            (4, 0x2989680, 0x2989678, (0x68, 0x70, 0x40, 0x50))]:
        direct = t == 3
        names = (["nonce", "gasPrice", "gas"] if t < 2 else
                 ["nonce", "gas", "maxFeePerGas", "maxPriorityFeePerGas"])
        base, slot = ("rbx", "8") if not t else ("r14", "0x18")
        pc = first
        observed = []
        for name, offset in zip(names, offsets, strict=True):
            narrow = name in ("gas", "nonce")
            helper = ((0x262d690 if narrow else 0x262d460) if direct else
                      (0x250e2a0 if narrow else 0x250e8f0))
            key = f"lea rsi, [@{NAMES[name]:x}]"
            args = "mov rdi, qword ptr [rsp + 8]|"+key if direct else key+"|lea rdi, [rsp + 0x10]"
            n = len(name)
            call_pc = seq(pc, f"lea rax, [{base} + {offset:#x}]|mov qword ptr [rsp + {slot}], rax|"
                          f"{args}|lea rcx, [rsp + {slot}]|mov edx, {n if n < 10 else hex(n)}")
            pc = seq(call_pc, f"call {helper:#x}|test rax, rax|jne {failure:#x}")
            call = code[call_pc]
            observed.append(f"{name}(+{offset:#x}, {call.address:#x}->{call.op_str})")
        summaries.append(f"type={t} " + " ".join(observed))
        # Next named operand bounds the group. No analysis of its payload.
        next_key = pc
        while code[next_key].mnemonic in ("mov", "lea") and "rip" not in code[next_key].op_str:
            next_key += code[next_key].size
        seq(next_key, "lea rsi, [@6018dc]")
        if failure != 0x2989ece:
            size = "0x18" if t == 0 else "0x78"
            seq(failure, f"add rsp, {size}|pop rbx|pop r14|ret")
    for a, target in [(0x298a1b0, 0x298a1bd), (0x29898e0, 0x29898ed), (0x2989673, 0x2989680)]:
        seq(a, f"test rax, rax|je {target:#x}")
    # Count only direct references to these two slices in the selected bodies.
    for start, count in [(0x2988400, 0), (0x2961fa0, 0), (0x298a150, 0), (0x299df00, 0),
                         (0x2989880, 1), (0x2989ad0, 2), (0x2989610, 1)]:
        for key in (0x6018e8, 0x6018f4):
            refs = [i.address for i in code.values() if start <= i.address < ENDS[start]
                    and "rip" in i.op_str and i.address + i.size + i.disp == key]
            equal(f"{start:x} references {key:x}", len(refs), count)


def quantities():
    data(0x5f1454, b",:")
    data(0x6021e2, bytes.fromhex("c12000806000"))
    for save, key, wide, direct, err, fmt_err in [
            (0x250e2be, 0x250e2f4, False, False, 0x250e397, 0x250e3c6),
            (0x262d6a6, 0x262d6de, False, True, 0x262d781, 0x262d7b0),
            (0x250e911, 0x250e947, True, False, 0x250e9f3, 0x250ea25),
            (0x262d479, 0x262d4b1, True, True, 0x262d55d, 0x262d58f)]:
        seq(save, "mov r14, rcx|mov r15, rdx|mov r12, rsi|" +
            ("mov r13, rdi|mov rbx, qword ptr [rdi + 8]" if direct else "mov rbx, qword ptr [r13 + 8]"))
        pc = seq(key, f"mov rdi, rbx|mov rdx, r12|mov rcx, r15|{STRING}|test rax, rax|jne {err:#x}|"
                 f"lea rsi, [@5f1455]|mov edx, 1|mov rdi, rbx|{WRITE}|test rax, rax|jne {err:#x}|"
                 "mov rax, qword ptr [r14]")
        if wide:
            pc = seq(pc, "movaps xmm0, xmmword ptr [rax]|movups xmmword ptr [rsp + 0x18], xmm0")
            length, payload, args, fn, vt = "0xa8", "0x18", "8", "29fcf00", "644a7e0"
        else:
            pc = seq(pc, "mov rax, qword ptr [rax]|mov qword ptr [rsp + 0x10], rax")
            length, payload, args, fn, vt = "0x68", "0x10", "0x18", "29fcce0", "644a720"
        arg_fn = "0x10" if wide else "0x20"
        seq(pc, f"mov qword ptr [rsp + {length}], 0|lea rax, [rsp + {payload}]|"
            f"mov qword ptr [rsp + {args}], rax|lea rax, [@{fn}]|mov qword ptr [rsp + {arg_fn}], rax|"
            f"lea rsi, [@{vt}]|lea rdx, [@6021e2]|lea rdi, [rsp + 0x28]|lea rcx, [rsp + {args}]|"
            f"call qword ptr [@64df6f0]|test al, al|jne {fmt_err:#x}|mov rcx, qword ptr [rsp + {length}]|"
            f"lea rdx, [rsp + 0x28]|mov rdi, rbx|{STRING}")


def formatting():
    data(0x455d40, b"0123456789abcdef")
    data(0x4790cd, b"0x")
    # 0xc1 selects explicit flags, no width/precision/index words.
    seq(0x1680511, "mov rbx, rcx|mov r13, rdx|mov r14, rdi|test bl, 1|jne 0x168068b|"
        "movzx eax, byte ptr [r13]")
    seq(0x1680530, "mov qword ptr [rbp - 0x50], rsi")
    seq(0x1680550, "movzx eax, byte ptr [r12]|mov r13, r12|test al, al|je 0x16806ab")
    seq(0x168066a, "test al, al|jne 0x16806af|inc r15|mov qword ptr [rbp - 0x30], r15|jmp 0x1680550")
    seq(0x168053c, "mov qword ptr [rbp - 0x30], 0|jmp 0x1680560")
    seq(0x1680560, "lea r12, [r13 + 1]|movzx r15d, al|test al, al|js 0x1680590")
    seq(0x1680590, "cmp al, 0x80|je 0x16805b5|cmp r15d, 0xc0|jne 0x16805dc")
    seq(0x16805dc, "mov ecx, 0x60000020|test al, 1|je 0x16805f0|mov ecx, dword ptr [r13 + 1]|"
        "add r13, 5|mov r12, r13|test al, 2|jne 0x168060d|xor edx, edx|"
        "mov r15, qword ptr [rbp - 0x30]|test al, 4|je 0x168061e")
    seq(0x168061e, "xor esi, esi|test al, 8|je 0x168062d")
    seq(0x168062d, "test al, 0x10|jne 0x168067a|test al, 0x20|je 0x1680640")
    seq(0x1680640, "mov rax, r15|shl rax, 4|mov dword ptr [rbp - 0x38], ecx|"
        "mov word ptr [rbp - 0x34], dx|mov word ptr [rbp - 0x32], si|mov qword ptr [rbp - 0x48], r14|"
        "mov rcx, qword ptr [rbp - 0x50]|mov qword ptr [rbp - 0x40], rcx|mov rdi, qword ptr [rbx + rax]|"
        "lea rsi, [rbp - 0x48]|call qword ptr [rbx + rax + 8]")
    # Two limbs, switching to the one-limb loop when high == 0.
    seq(0x29fcf04, "cmp qword ptr [rdi + 8], 0|je 0x29fcf4d|mov rdx, qword ptr [rdi]|"
        "mov rax, qword ptr [rdi + 8]|xor r9d, r9d|lea rcx, [@455d40]")
    seq(0x29fcf20, "mov rdi, rax|shld rdi, rdx, 0x3c|shr rax, 4|and edx, 0xf|"
        "movzx edx, byte ptr [rdx + rcx]|mov byte ptr [rsp + r9 + 0x27], dl|dec r9|"
        "mov rdx, rdi|or rdi, rax|jne 0x29fcf20|lea r8, [rsp + r9]|add r8, 0x28|jmp 0x29fcf82")
    for load, loop in [(0x29fcce4, 0x29fcd00), (0x29fcf4d, 0x29fcf60)]:
        seq(load, "mov rax, qword ptr [rdi]|xor r9d, r9d|lea rcx, [@455d40]")
        seq(loop, "mov edx, eax|and edx, 0xf|shr rax, 4|movzx edx, byte ptr [rdx + rcx]|"
            f"mov byte ptr [rsp + r9 + 0x17], dl|dec r9|test rax, rax|jne {loop:#x}|"
            "lea r8, [rsp + r9]|add r8, 0x18|neg r9|lea rdx, [@4790cd]|mov ecx, 2|"
            "mov rdi, rsi|mov esi, 1|call qword ptr [@64dfa00]")
    # pad_integral, nonnegative, no plus, alternate prefix, width zero.
    seq(0x167e9e1, "mov r14, r9|mov qword ptr [rbp - 0x48], r8|mov r13, rcx|mov r12, rdi")
    seq(0x167e9ee, "mov r15d, dword ptr [rdi + 0x10]|mov eax, r15d|and eax, 0x200000|"
        "mov ecx, 0x110000|mov edi, 0x2b|cmove edi, ecx|shr eax, 0x15|test esi, esi|"
        "mov r8d, 0x2d|cmovne r8d, edi|mov ebx, 1|cmovne rbx, rax|add rbx, r9|"
        "test r15d, 0x800000|mov qword ptr [rbp - 0x50], r13|jne 0x167ea88")
    seq(0x167ea88, "cmp r13, 0x20|jae 0x167eaa5|test r13, r13|mov rsi, rdx|je 0x167ead2|"
        "cmp r13, 4|jae 0x167ead9|xor ecx, ecx|xor eax, eax|jmp 0x167ed09")
    seq(0x167ed09, "xor edx, edx|cmp byte ptr [rsi + rcx], 0xc0|setge dl|add rax, rdx|inc rcx")
    seq(0x167ed18, "cmp r13, rcx|jne 0x167ed09|add rbx, rax|movzx r13d, word ptr [r12 + 0x14]|"
        "cmp rbx, r13|jae 0x167ea40")
    seq(0x167ea40, "mov rbx, qword ptr [r12]|mov r15, qword ptr [r12 + 8]|mov rcx, rsi|mov rdi, rbx|"
        "mov rsi, r15|mov edx, r8d|mov r8, qword ptr [rbp - 0x50]|call 0x1686260|mov ecx, eax|"
        "mov al, 1|test cl, cl|jne 0x167eeb2|mov rax, qword ptr [r15 + 0x18]|mov rdi, rbx|"
        "mov rsi, qword ptr [rbp - 0x48]|mov rdx, r14")
    seq(0x167ea86, "jmp rax")
    seq(0x168626b, "mov rbx, r8|mov r14, rcx|mov r15, rsi|cmp edx, 0x110000|je 0x1686290")
    seq(0x1686290, "test r14, r14|je 0x16862a9|mov rax, qword ptr [r15 + 0x18]|mov rsi, r14|mov rdx, rbx")
    seq(0x16862a7, "jmp rax")
    for a, n, overflow, full in [(0x2b41458, 256, 0x2b4149c, 0x2b4148c),
                                  (0x2b414c8, 128, 0x2b4150c, 0x2b414fc),
                                  (0x2b41538, 64, 0x2b4156d, 0x2b41560)]:
        seq(a-3, "mov r14, rdi")
        seq(a, f"mov rdi, qword ptr [rdi + {n:#x}]|mov r15, rdi|add r15, rdx|jb {overflow:#x}|"
            f"cmp r15, {n:#x}|ja {full:#x}|mov rbx, rdx|add rdi, r14|{MEMCPY}|"
            f"add rbx, qword ptr [r14 + {n:#x}]")
    seq(0x2b41485, "mov qword ptr [r14 + 0x100], rbx")
    seq(0x2b414f5, "mov qword ptr [r14 + 0x80], rbx")
    seq(0x2b4155c, "mov qword ptr [r14 + 0x40], rbx")


def quoted():
    data(0x5f144c, b'"')
    seq(0x25bf16e, "mov r14, rcx|mov r15, rdx|mov rbx, rdi|lea rsi, [@5f144c]|mov edx, 1|"
        f"{WRITE}|test rax, rax|jne 0x25bf278|mov rbp, qword ptr [@64e13d8]|"
        "mov qword ptr [rsp + 0x10], rbx|xor r13d, r13d|cmp r14, r13|je 0x25bf247|"
        "movzx r12d, byte ptr [r15 + r13]|movzx ebx, byte ptr [rbp + r12]|"
        "inc r13|test bl, bl|je 0x25bf1a0")
    alphabet = set(b"0123456789abcdefx" + "".join(NAMES).encode())
    equal("escape table", {read(".rodata", 0x946dcc + c, 1) for c in alphabet}, {b"\0"})
    evidence[0x946dcc] = f"ESCAPE 946dcc zero entries for {bytes(sorted(alphabet))!r}"
    seq(0x25bf247, "test r14, r14|mov rbx, qword ptr [rsp + 0x10]|je 0x25bf264|mov rdi, rbx|"
        f"mov rsi, r15|mov rdx, r14|{WRITE}|test rax, rax|jne 0x25bf278|lea rsi, [@5f144c]|"
        f"mov edx, 1|mov rdi, rbx|{WRITE}")
    seq(0x22f2f87, "mov rbx, rdx|mov qword ptr [rsp], rsi|mov r14, qword ptr [rdi]|"
        "mov rsi, qword ptr [r14 + 0x10]|lea rax, [rsi + rdx]|cmp qword ptr [r14 + 0x18], rax|"
        "jae 0x22f3075")
    seq(0x22f3075, "mov rax, qword ptr [r14]|sub rax, rsi|cmp rbx, rax|ja 0x22f30ac|"
        "add rsi, qword ptr [r14 + 8]|mov rdi, rsi|mov rsi, qword ptr [rsp]|"
        f"mov rdx, rbx|{MEMCPY}|add qword ptr [r14 + 0x10], rbx|xor eax, eax")


def controls():
    # Mutate only one decoded instruction or one read-only slice in memory.
    # Rerun the relevant operand checks after authentication. Require rejection
    # at the intended witness, not a digest failure or an undecodable stream.
    cases = [
        ("single reply target", replies, 0x260c155, 1, 1),
        ("full array gate", replies, 0x25a44dc, 0, 1),
        ("fixed price suppression", replies, 0x22e06e8, -1, 1),
        ("alternate layout source", dispatch, 0x22b3365, -1, 0x40),
        ("priority upper limb", fee_copies, 0x233109e, -1, 8),
        ("legacy gasPrice width", fields, 0x296203c, 1, 0x250e2a0),
        ("type 1 fixed price source", fields, 0x298a1e6, -1, 0x10),
        ("type 2 max length 12 to 11", fields, 0x2989959, 1, 7),
        ("type 3 invert layout gate", fields, 0x2989b0b, 0, 1),
        ("type 3 priority length 20 to 19", fields, 0x2989c28, 1, 7),
        ("type 3 skip priority on success", fields, 0x2989dbc, 1, 1),
        ("type 4 alias priority to max", fields, 0x29896ff, -1, 0x10),
        ("type 4 use narrow helper", fields, 0x29896f1, 1, 0x250e2a0),
        ("direct formatter width", quantities, 0x262d502, 3, 0x29fcce0),
        ("invert high limb gate", formatting, 0x29fcf09, 0, 1),
        ("wrong cross-limb shift", formatting, 0x29fcf23, -1, 1),
        ("wrong zero termination", formatting, 0x29fcf78, 0, 1),
        ("closing quote length", quoted, 0x25bf26b, 1, 1),
    ]
    slices = [
        ("type 2 dispatch", dispatch, 0x5e960c, 20, 8, 1),
        ("max spelling", fields, 0x6018e8, 12, 3, 32),
        ("priority spelling", fields, 0x6018f4, 20, 3, 32),
        ("alternate format bit", quantities, 0x6021e2, 6, 3, 128),
        ("uppercase digit", formatting, 0x455d40, 16, 10, 32),
        ("prefix case", formatting, 0x4790cd, 2, 1, 32),
    ]

    def reject(label, check, pc, before, after):
        try:
            check()
        except Mismatch as exc:
            equal("control site", f"{pc:x}:" in str(exc), True)
            print(f"REJECT {label} {pc:x} {before.hex()} -> {after.hex()} ({exc})")
        else:
            raise Mismatch(f"accepted {label}")

    for label, check, pc, index, change in cases:
        old = code[pc]
        raw = bytearray(old.bytes)
        if change > 0xff:  # Redirect a relative operand to a different valid helper.
            struct.pack_into("<i", raw, index, change - pc - old.size)
        else:
            raw[index] ^= change
        changed, = MD.disasm(bytes(raw), pc)
        equal(label, changed.size, old.size)
        code[pc] = changed
        try:
            reject(label, check, pc, old.bytes, raw)
        finally:
            code[pc] = old
    for label, check, pc, n, index, mask in slices:
        old = read(".rodata", pc, n)
        raw = bytearray(old)
        raw[index] ^= mask
        changes[pc] = bytes(raw)
        try:
            reject(label, check, pc, old, raw)
        finally:
            del changes[pc]
    return len(cases) + len(slices)


def verify():
    evidence.clear()
    summaries.clear()
    replies()
    dispatch()
    fee_copies()
    fields()
    quantities()
    formatting()
    quoted()
    return tuple(evidence[k] for k in sorted(evidence)), tuple(summaries)


if __name__ == "__main__":
    open_image()
    raw, results = verify()
    print(*raw, *results, sep="\n")
    count = controls()
    equal("post-control replay", verify(), (raw, results))
    print(f"PASS {len(ENDS)} actual FDEs, {len(results)} field sequences, "
          f"{count} rejected mutations, clean replay identical. Static checks only.")
