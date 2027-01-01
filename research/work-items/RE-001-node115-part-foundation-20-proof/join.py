"""Read the #115 alternate-name relative path. No file lookup or node execution."""
import hashlib
from pathlib import Path
import struct
import sys

import capstone as cs

sys.path.insert(0, "tools")
from elf_index import sections


NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BODY = "28082d30c2e026677f68ef5821d765f96b36d8d669fc63734ff99caf7e483c1e"
START, END = 0x5c83460, 0x5c84111
FDE = 0x13cc970


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def decode(raw):
    engine = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    engine.detail = True
    code = {i.address: i for i in engine.disasm(raw, START)}
    check(sum(i.size for i in code.values()) == END - START, "decode")
    return code


def operands(code):
    expected = {
        0x5c839da: "cmp byte ptr [r13], 0x2f",
        0x5c83b92: "add al, 0xf9",
        0x5c83b94: "cmp al, 3",
        0x5c83b96: "jae 0x5c83bfd",
        0x5c83ba9: "test rdx, rdx",
        0x5c83bf2: "cmp byte ptr [r14 + rbx - 1], 0x2f",
        0x5c83bf8: "setne al",
        0x5c83bfd: "mov qword ptr [rbp - 0xa0], rbx",
        0x5c83c48: "xor eax, eax",
        0x5c83c53: "cmp byte ptr [r13], 0x2f",
        0x5c83c75: "je 0x5c83cbd",
        0x5c83cac: "mov byte ptr [r14 + r15], 0x2f",
        0x5c83cb1: "inc r15",
        0x5c83cce: "ja 0x5c83fa2",
        0x5c83cd7: "je 0x5c83cf2",
        0x5c83cd9: "add r14, r15",
        0x5c83cdc: "mov rdi, r14",
        0x5c83cdf: "mov rsi, r13",
        0x5c83ce2: "mov rdx, rbx",
        0x5c83cf2: "add r15, rbx",
        0x5c83d03: "mov rsi, r14",
        0x5c83d06: "mov rdx, r15",
        0x5c83d46: "cmp eax, 0x8000",
        0x5c83d54: "mov qword ptr [rbp - 0x90], rax",
        0x5c83d63: "movdqa xmmword ptr [rbp - 0xa0], xmm0",
        0x5c83dd9: "call 0x5ca08c0",
        0x5c83dde: "mov r15, qword ptr [rbp - 0xa0]",
    }
    for pc, text in expected.items():
        ins = code[pc]
        check(f"{ins.mnemonic} {ins.op_str}" == text, hex(pc))
    delta = code[0x5c83b92].operands[1].imm
    limit = code[0x5c83b94].operands[1].imm
    check([t for t in range(256) if (t + delta) % 256 < limit] == [7, 8, 9], "tag set")


def walk(code, start, end, taken, calls):
    path = set()
    seen = []
    pc = start
    while pc != end:
        check(pc in code, f"pc {pc:#x} outside decoded code")
        check(pc not in path, "loop")
        path.add(pc)
        ins = code[pc]
        if ins.mnemonic == "call":
            seen.append(pc)
        if ins.group(cs.CS_GRP_JUMP) and (ins.mnemonic == "jmp" or pc in taken):
            check(ins.operands[0].type == cs.CS_OP_IMM, "branch")
            pc = ins.operands[0].imm
        else:
            check(ins.mnemonic not in ("ret", "ud2"), "unexpected stop")
            pc += ins.size
    check(seen == calls and taken <= path, f"route from {start:#x}")
    return path


def routes(code):
    # Local branch walks. Different calls may return different lengths.
    paths = [
        ("empty-name", 0x5c839d2, 0x5c83a25, {0x5c839d5}, []),
        ("relative", 0x5c839d2, 0x5c83a25, {0x5c839df}, []),
        ("component", 0x5c83acb, 0x5c83b8b, set(), [0x5c83b85]),
        ("no-parent", 0x5c83b8b, 0x5c83dde, {0x5c83b96, 0x5c83c07}, []),
        ("no-parent-release", 0x5c83b8b, 0x5c83dde, {0x5c83b96}, [0x5c83c16]),
        ("empty-parent", 0x5c83b8b, 0x5c83c4a, {0x5c83bb0}, [0x5c83b9f]),
        ("parent-copy", 0x5c83b8b, 0x5c83c4a, set(), [0x5c83b9f, 0x5c83bb8, 0x5c83bd7]),
        ("separator", 0x5c83c4a, 0x5c83cc4, {0x5c83c58}, [0x5c83c92]),
        ("no-separator", 0x5c83c4a, 0x5c83cc4, {0x5c83c58, 0x5c83c75}, []),
        ("separator-only", 0x5c83c4a, 0x5c83d0f, {0x5c83c51, 0x5c83cd7},
         [0x5c83c92, 0x5c83d09]),
        ("no-copy", 0x5c83c4a, 0x5c83d0f, {0x5c83c51, 0x5c83c75, 0x5c83cd7},
         [0x5c83d09]),
        ("reserve-copy", 0x5c83cc4, 0x5c83d0f, {0x5c83cce},
         [0x5c83fba, 0x5c83ce5, 0x5c83d09]),
        ("regular-no-release", 0x5c83d0f, 0x5c83dde, {0x5c83d16}, []),
        ("regular", 0x5c83d0f, 0x5c83dde, {0x5c83d16, 0x5c83d80}, [0x5c83c16]),
        ("other-mode", 0x5c83d0f, 0x5c83dde, {0x5c83d16, 0x5c83d4b},
         [0x5c83d99, 0x5c83dbe, 0x5c83dd9]),
        ("tag-two", 0x5c83d0f, 0x5c83dde, set(),
         [0x5c83d34, 0x5c83d99, 0x5c83dbe, 0x5c83dd9]),
        ("sentinel", 0x5c83dde, 0x5c83779, set(), []),
        ("candidate", 0x5c83dde, 0x5c83e0d, {0x5c83de8}, [0x5c83e08]),
    ]
    used = set()
    for name, start, end, taken, calls in paths:
        used.update(walk(code, start, end, taken, calls))
        print(name, hex(start), hex(end), "taken", *map(hex, sorted(taken)))
    for pc in sorted(used):
        i = code[pc]
        print(hex(pc), i.bytes.hex(), i.mnemonic, i.op_str)


def main():
    blob = Path("artifacts/node/115/hl-node").read_bytes()
    check(hashlib.sha256(blob).hexdigest() == NODE, "node")
    sec = {s["name"]: s for s in sections(blob)}

    def offset(name, addr, length):
        s = sec[name]
        at = addr - s["address"]
        check(0 <= at <= s["size"] - length, name)
        return s["offset"] + at

    length, back, disp, span = struct.unpack_from("<IIiI", blob, offset(".eh_frame", FDE, 16))
    cie = FDE + 4 - back
    check(length >= 12 and FDE + 8 + disp == START and START + span == END, "FDE")
    check(struct.unpack_from("<I", blob, offset(".eh_frame", cie + 4, 4))[0] == 0, "CIE")
    at = offset(".text", START, span)
    raw = blob[at:at + span]
    check(hashlib.sha256(raw).hexdigest() == BODY, "body")
    code = decode(raw)
    operands(code)
    print(NODE, hex(FDE), hex(START), hex(END), BODY)
    rela = sec[".rela.dyn"]
    records = set()
    slots = {
        0x5c83b85: (0x64e0938, 8, 0x5cab560),
        0x5c83b9f: (0x64e09b0, 8, 0x5c8e8c0),
        0x5c83bd7: (0x64df508, (7 << 32) | 6, 0),
        0x5c83ce5: (0x64df508, (7 << 32) | 6, 0),
        0x5c83d09: (0x64e0930, 8, 0x5c9c810),
    }
    addresses = {row[0] for row in slots.values()}
    for row in struct.iter_unpack("<QQq", memoryview(blob)[rela["offset"]:rela["offset"] + rela["size"]]):
        if row[0] in addresses:
            check(row not in records, "duplicate")
            records.add(row)
    check(records == set(slots.values()), "dynamic bindings")
    name, _, _, index = struct.unpack_from("<IBBH", blob, sec[".dynsym"]["offset"] + 7 * 24)
    pos = sec[".dynstr"]["offset"] + name
    check(index == 0 and blob[pos:pos + 7] == b"memcpy\0", "memcpy")
    for pc, (slot, info, target) in slots.items():
        i = code[pc]
        check(i.op_str.startswith("qword ptr [rip + ") and
              pc + i.size + i.operands[0].mem.disp == slot, "indirect call")
        print(hex(pc), hex(slot), hex(info), hex(target) if target else "memcpy")
    routes(code)
    for pc in (0x5c83b92, 0x5c83b94, 0x5c83bf2, 0x5c83cac, 0x5c83cd7, 0x5c83d46, 0x5c83d54):
        changed = bytearray(raw)
        changed[pc - START + code[pc].size - 1] ^= 1
        try:
            operands(decode(changed))
        except ValueError as exc:
            check(str(exc) == hex(pc), "wrong rejection")
            print("rejected", hex(pc))
        else:
            raise ValueError("undetected control")


if __name__ == "__main__":
    main()
