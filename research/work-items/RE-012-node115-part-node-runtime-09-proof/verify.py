"""Static #115 checks for the two address-valued replica success arms."""
import hashlib
from pathlib import Path
import struct
import sys

import capstone as cs

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import unwind_index
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXTENTS = {
    0x507ac50: 0x507add0, 0x59227c0: 0x5922998, 0x5086930: 0x5086ab0,
    0x4d8e0a0: 0x4d8eac8, 0x50993c0: 0x50995e3, 0x506d150: 0x506d2f2,
    0x4e1c250: 0x4e1c354, 0x2eabb50: 0x2eabcde,
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def main():
    image = bytearray((ROOT / "artifacts/node/115/hl-node").read_bytes())
    require(hashlib.sha256(image).hexdigest() == SHA, "target digest")
    print("RE-012 #3927 Linux x86-64 #115", SHA, "capstone", cs.__version__)
    sections, _ = unwind_index(image)
    _, records = eh_frame_records(image, sections)
    require(EXTENTS.items() <= {(r["start"], r["end"]) for r in records}, "FDE bounds")

    def offset(va, size):
        for s in sections:
            if s["type"] != 8 and s["address"] <= va and va + size <= s["address"] + s["size"]:
                return s["offset"] + va - s["address"]
        raise ValueError(hex(va))

    def read(va, size):
        pos = offset(va, size)
        return bytes(image[pos:pos + size])

    rela = next(s for s in sections if s["name"] == ".rela.dyn")
    rel = {addr: value for addr, info, value in
           struct.iter_unpack("<QQq", read(rela["address"], rela["size"])) if info == 8}
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True

    def trace(verbose):
        code = {}
        for start, end in EXTENTS.items():
            body = read(start, end - start)
            decoded = list(md.disasm(body, start))
            require(decoded and decoded[-1].address + decoded[-1].size == end, "decode")
            code.update((i.address, i) for i in decoded)
            if verbose:
                print(f"FDE {start:#x}..{end:#x} {len(body)} bytes")
        for a, i in code.items():
            if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
                require(i.operands[0].imm in code, f"branch boundary {a:x}")

        def ins(a, expected):
            i = code[a]
            text = i.mnemonic + " " + i.op_str
            require(text == expected, f"{a:x} {text}")
            if verbose:
                print(f"{a:x} {i.bytes.hex()} {text}")

        def rip(a, reg):
            i = code[a]
            require(i.mnemonic == "lea" and i.reg_name(i.operands[0].reg) == reg
                    and i.operands[1].mem.base == cs.x86.X86_REG_RIP, "rip lea")
            addr = a + i.size + i.operands[1].mem.disp
            if verbose:
                print(f"{a:x} {i.bytes.hex()} lea {reg} -> {addr:#x}")
            return addr

        def label(site, expected):
            desc = rip(site, "rcx")
            length, = struct.unpack("<Q", read(desc + 24, 8))
            target = rel[desc + 16]
            require(length == len(expected) and read(target, length) == expected, "label")
            if verbose:
                print(f"RELATIVE {desc+16:#x} -> {target:#x} len={length} {expected!r}")

        ins(0x507ad0a, "jmp 0x59227c0")
        ins(0x59227c9, "mov rbx, rdi")
        ins(0x59227cc, "cmp byte ptr [rdi], 0xf")
        ins(0x59227cf, "jne 0x5922859")
        ins(0x5922849, "call 0x509a4c0")
        require(read(rip(0x5922884, "rsi"), 6) == b"status", "status")
        label(0x592288b, b"ok")
        ins(0x592289c, "call 0x50993c0")
        require(read(rip(0x59228ad, "rsi"), 8) == b"response", "response")
        ins(0x59228be, "mov rcx, rbx")
        ins(0x59228c1, "call 0x5086930")
        ins(0x59228c9, "jne 0x59228ff")
        ins(0x5086944, "mov rbx, rcx")
        ins(0x50869d6, "mov rdi, rbx")
        ins(0x50869ea, "jmp 0x4d8e0a0")
        ins(0x4d8e0a9, "mov rbx, rdi")
        ins(0x4d8e0ac, "movzx eax, byte ptr [rdi]")
        table = rip(0x4d8e0af, "rcx")
        ins(0x4d8e0b6, "movsxd rax, dword ptr [rcx + rax*4]")
        ins(0x4d8e0ba, "add rax, rcx")
        ins(0x4d8e0bd, "jmp rax")
        ins(0x50993d4, "mov rbx, rcx")
        ins(0x5099447, "mov rsi, qword ptr [rbx + 0x10]")
        ins(0x509944b, "mov rdx, qword ptr [rbx + 0x18]")
        for tag, arm, name in [(2, 0x4d8e3a5, b"createVault"), (7, 0x4d8e4a0, b"createSubAccount")]:
            delta, = struct.unpack("<i", read(table + tag * 4, 4))
            require(table + delta == arm and arm in code, "dispatch")
            if verbose:
                print(f"tag {tag} -> {arm:#x}")
            require(read(rip(arm + 0x2b, "rsi"), 4) == b"type", "type")
            label(arm + 0x32, name)
            ins(arm + 0x43, "call 0x50993c0")
            ins(arm + 0x4b, "jne 0x4d8e82e")
            ins(arm + 0x5c, "inc rbx")
            require(read(rip(arm + 0x5f, "rsi"), 4) == b"data", "data")
            ins(arm + 0x70, "mov rcx, rbx")
            ins(arm + 0x73, "call 0x506d150")
            ins(arm + 0x78, "jmp 0x4d8e800")
        ins(0x4d8e803, "jne 0x4d8e82e")
        ins(0x506d167, "mov rbx, rcx")
        ins(0x506d20d, "mov esi, 0x2a")
        ins(0x506d212, "mov ecx, 0x14")
        ins(0x506d217, "mov rdx, rbx")
        ins(0x506d21d, "call 0x4e1c250")
        ins(0x4e1c25d, "xor r8d, r8d")
        ins(0x4e1c260, "call qword ptr [rip + 0x16c8aa2]")
        require(rel[0x4e1c266 + code[0x4e1c260].operands[0].mem.disp] == 0x2eabb50, "hex slot")
        ins(0x4e1c27a, "mov byte ptr [rcx + rsi], 0x22")
        ins(0x4e1c29d, "mov byte ptr [rax + rsi], 0x22")
        ins(0x2eabb62, "mov word ptr [rdi], 0x7830")
        require(read(rip(0x2eabb89, "rax"), 16) == b"0123456789abcdef", "digits")

    trace(True)
    for addr, replacement, reason in [
        (0x914de4 + 2 * 4, read(0x914de4 + 7 * 4, 4), "dispatch"),
        (0x506d213, b"\x13", "506d212 mov ecx, 0x13"),
    ]:
        pos = offset(addr, len(replacement))
        saved = read(addr, len(replacement))
        image[pos:pos + len(saved)] = replacement
        try:
            trace(False)
        except ValueError as exc:
            require(str(exc) == reason, str(exc))
            print(f"rejected {addr:#x} {saved.hex()} -> {replacement.hex()} ({exc})")
        else:
            raise ValueError("corruption accepted")
        finally:
            image[pos:pos + len(saved)] = saved


if __name__ == "__main__":
    main()
