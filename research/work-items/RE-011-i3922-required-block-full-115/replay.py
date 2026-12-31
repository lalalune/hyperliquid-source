"""Read-only #115 ELF checks for the two positional block readers."""
import hashlib
import json
import struct
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_REG_RIP
from elftools.elf.elffile import ELFFile

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VECTORS = "558b6608983fafcd1f255b294b8c4b04674f50facc442262c1b5e2bba081cf45"
BOUNDS = {
    0x2d03830: 0x2d038db, 0x2d038e0: 0x2d0398b,
    0x2d04540: 0x2d04ff8, 0x2d058b0: 0x2d062ec,
    0x2d0fc60: 0x2d0ffed, 0x2d10a60: 0x2d10d7e,
    0x2d0fff0: 0x2d1030b, 0x2d10d80: 0x2d10f23,
    0x1d6b530: 0x1d6b6ae, 0x1e3e5e0: 0x1e3e7b9,
}
SLOTS = {
    0x6450b60: 0x2d04540, 0x6450b80: 0x2d058b0,
    0x6445618: 0x2a23350, 0x6445688: 0x2a24880,
}


def require(condition, what):
    if not condition:
        raise ValueError(what)


def inspect(ins, read, report):
    def at(va, mnemonic):
        i = ins[va]
        require(i.mnemonic == mnemonic, hex(va))
        report(f"{va:#x}  {i.bytes.hex():20} {mnemonic} {i.op_str}")
        return i

    def op(va, mnemonic, operands):
        require(at(va, mnemonic).op_str == operands, hex(va))

    def rip(va):
        i = at(va, "lea")
        m = i.operands[1].mem
        require(m.base == X86_REG_RIP, hex(va))
        return va + i.size + m.disp

    def text(va, expected):
        addr = rip(va)
        got = read(addr, len(expected))
        require(got == expected, hex(va))
        report(f"  -> {addr:#x} {got!r}")

    # Closures from RE-012 #11361, then the inner handler table of each poll.
    for va, table in [(0x2d0389d, 0x6450b48), (0x2d0394d, 0x6450b68),
                      (0x2d04924, 0x6445600), (0x2d05c0c, 0x6445670)]:
        require(rip(va) == table and table + 24 in SLOTS, hex(va))

    for va, name, ty in [(0x2d04cf5, b"hash", b"B256"), (0x2d05fcb, b"number", b"BlockNumberOrTag"),
                         (0x2d04d54, b"full", b"bool"), (0x2d0602a, b"full", b"bool")]:
        text(va, name)
        text(va + 7, ty)
        for pos, length in [(va + 22, len(name)), (va + 27, len(ty))]:
            require(at(pos, "mov").operands[1].imm == length, hex(pos))

    # Two sequential reads share the same mutable cursor. Tag 3 enters success.
    for va, spec in {
        0x2d0476d: "cmp r15, 2", 0x2d04771: "jne 0x2d0478f",
        0x2d04779: "cmp ecx, 0x5d5b", 0x2d0477f: "setne r15b", 0x2d0478c: "add r15d, r15d",
        0x2d047a4: "lea rsi, [rsp + 0xb8]", 0x2d047ac: "call 0x2d0fc60",
        0x2d047b1: "cmp dword ptr [rsp + 0x10], 3", 0x2d047bb: "jne 0x2d04cc1",
        0x2d047e0: "lea rsi, [rsp + 0xb8]", 0x2d047e8: "call 0x2d0fff0",
        0x2d047ed: "cmp dword ptr [rsp + 0x10], 3", 0x2d047f2: "jne 0x2d04d20",
        0x2d047f8: "movzx eax, byte ptr [rsp + 0x18]", 0x2d04817: "jmp 0x2d0487c",
        0x2d048da: "and al, 1", 0x2d048dc: "mov byte ptr [rsp + 0x3b1], al",
        0x2d0490a: "lea rsi, [rsp + 0x190]", 0x2d04dde: "mov r15d, 4",
        0x2d04de9: "jmp 0x2d04ad7", 0x2d04b4a: "mov qword ptr [rsp + 0x560], r15",
        0x2d04be0: "lea rdx, [rsp + 0x550]", 0x2d04be8: "call 0x22d0ca0",
        0x2d05b03: "cmp rbp, 2", 0x2d05b07: "jne 0x2d05b23",
        0x2d05b0e: "cmp ecx, 0x5d5b", 0x2d05b14: "setne bpl", 0x2d05b21: "add ebp, ebp",
        0x2d05b32: "lea rsi, [rsp + 0x58]", 0x2d05b37: "call 0x2d10a60",
        0x2d05b3c: "cmp dword ptr [rsp + 8], 3", 0x2d05b45: "jne 0x2d05f97",
        0x2d05b5a: "lea rsi, [rsp + 0x58]", 0x2d05b5f: "call 0x2d0fff0",
        0x2d05b64: "cmp dword ptr [rsp + 8], 3", 0x2d05b69: "jne 0x2d05ff6",
        0x2d05b72: "movzx eax, byte ptr [rsp + 0x10]", 0x2d05b7c: "jmp 0x2d05ba6",
        0x2d05bc2: "and al, 1", 0x2d05bc4: "mov byte ptr [rsp + 0x308], al",
        0x2d05bf2: "lea rsi, [rsp + 0x140]", 0x2d060b5: "mov r12d, 4",
        0x2d060c0: "jmp 0x2d05db1", 0x2d05e22: "mov qword ptr [rsp + 0x510], r12",
        0x2d05eb8: "lea rdx, [rsp + 0x500]", 0x2d05ec0: "call 0x22d0ca0",
        0x2d10005: "mov r15, qword ptr [rsi + 8]", 0x2d10019: "test r15, r15",
        0x2d1001c: "je 0x2d10221", 0x2d1002a: "cmp eax, 0x2c",
        0x2d1002d: "je 0x2d10051", 0x2d1002f: "cmp eax, 0x5b",
        0x2d10032: "je 0x2d10051", 0x2d10034: "cmp eax, 0x5d",
        0x2d10037: "jne 0x2d100ef", 0x2d10044: "mov qword ptr [r14 + 8], 0",
        0x2d1004c: "jmp 0x2d10221", 0x2d10066: "inc r12",
        0x2d10083: "mov qword ptr [rsp + 0x18], r12",
        0x2d100bf: "call 0x1d6b530", 0x1d6b584: "mov byte ptr [rdi], 2",
        0x1d6b5b8: "call 0x1e3e5e0", 0x2d100cc: "cmp al, 2",
        0x2d100ce: "jne 0x2d10134", 0x2d100d7: "je 0x2d10221",
        0x2d100ea: "jmp 0x2d10221", 0x2d10134: "test al, 1",
        0x2d10136: "je 0x2d101a1", 0x2d10157: "call 0x2d10d80",
        0x2d101a1: "movzx ebp, byte ptr [rsp + 0xb1]", 0x2d101f1: "and bpl, 1",
        0x2d101f5: "mov qword ptr [rsp + 0x60], 3",
        0x2d101fe: "mov byte ptr [rsp + 0x68], bpl",
        0x1e3e65b: "je 0x1e3e6d7", 0x1e3e661: "jne 0x1e3e785",
        0x1e3e6cb: "mov al, 1", 0x1e3e6d0: "je 0x1e3e747",
        0x1e3e745: "xor eax, eax", 0x1e3e747: "mov byte ptr [rbx + 1], al",
        0x1e3e79a: "call 0x1d76fd0", 0x1e3e7a5: "call 0x2cf8390",
        0x2d0fc8d: "je 0x2d0ff04", 0x2d10a8e: "je 0x2d10c92",
        0x2d10270: "mov ecx, 0xe", 0x2d10e54: "mov ecx, 0xe",
    }.items():
        op(va, *spec.split(" ", 1))

    for word, sites in [(b"true", (0x1e3e65d, 0x1e3e68b, 0x1e3e6ab, 0x1e3e6cd)),
                        (b"false", (0x1e3e657, 0x1e3e6f7, 0x1e3e70f, 0x1e3e728, 0x1e3e740))]:
        spelling = bytes(at(site, "cmp").operands[1].imm for site in sites)
        require(spelling == word, word)
        report(f"  spelling {spelling!r}")

    # The decoder error and the exhaustion case share an error constructor.
    for start, msg, code in [(0x2d0ff04, 0x2d0ff4a, 0x2d0ff5e),
                             (0x2d10c92, 0x2d10cd7, 0x2d10ce9),
                             (0x2d10221, 0x2d10266, 0x2d10278),
                             (None, 0x2d10e48, 0x2d10e5c)]:
        if start:
            op(start, "mov", "edi, 0xe")
            data = bytearray(14)
            for offset, dst in [(20, 6), (34, 0)]:
                mov = at(start + offset, "movabs")
                store = at(mov.address + mov.size, "mov")
                require(store.operands[0].mem.disp == dst, hex(start))
                data[dst:dst + 8] = struct.pack("<Q", mov.operands[1].imm)
            require(data == b"No more params", hex(start))
            report(f"  data {bytes(data)!r}")
        text(msg, b"Invalid params")
        op(code, "mov", "esi, 0xffff80a6")
        op(code + 5, "call", "0x25cd880")


def static(f):
    require(hashlib.file_digest(f, "sha256").hexdigest() == NODE, "target digest")
    print("node #115", NODE)
    f.seek(0)
    elf = ELFFile(f)

    def read(addr, n):
        f.seek(next(elf.address_offsets(addr, n)))
        return f.read(n)

    hdr = elf.get_section_by_name(".eh_frame_hdr")
    base, header = hdr["sh_addr"], hdr.data()
    require(header[:4] == bytes.fromhex("011b033b"), "unwind encodings")
    index = {base + a: base + b for a, b in struct.iter_unpack("<ii", header[12:])
             if base + a in BOUNDS}
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    ins = {}
    for va, end in BOUNDS.items():
        fde = index[va]
        delta, n = struct.unpack("<iI", read(fde + 8, 8))
        require(fde + 8 + delta == va and va + n == end, hex(fde))
        print(f"FDE {fde:#x} covers {va:#x}..{end:#x}")
        ins.update((i.address, i) for i in md.disasm(read(va, n), va))
    relas = struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
    found = {a: b for a, k, b in relas if k == 8 and a in SLOTS}
    require(found == SLOTS, "R_X86_64_RELATIVE poll slots")
    for slot, target in found.items():
        print(f"table {slot - 24:#x} +24 -> {target:#x}")
    inspect(ins, read, print)

    # Change a single operand in a private instruction copy after digest verification.
    for va in [0x2d047e8, 0x2d05b5f, 0x2d047f2, 0x2d05b69, 0x2d1001c,
               0x2d10034, 0x2d1004c, 0x2d101f5, 0x1e3e68b, 0x2d10243, 0x2d10278]:
        raw = bytearray(ins[va].bytes)
        raw[-1] ^= 1
        changed = next(md.disasm(raw, va))
        try:
            inspect(ins | {va: changed}, read, lambda _: None)
        except ValueError as error:
            print(f"rejected {va:#x} {raw.hex()} by {error}")
        else:
            raise ValueError(f"undetected change {va:#x}")


def vectors(path):
    data = path.read_bytes()
    require(hashlib.sha256(data).hexdigest() == VECTORS, "vector digest")
    print("RE-012 #11361 vectors", VECTORS)
    rows = json.loads(data)
    for method, selector in [("eth_getBlockByNumber", "0x1234"),
                             ("eth_getBlockByHash", "0x" + bytes(range(1, 33)).hex())]:
        counts = [0, 0, 0]
        for name, raw, result in rows:
            if name != method:
                continue
            if raw not in (None, "null", "[]", "[ ]") and not (
                raw.startswith("[") and raw[1:].lstrip().startswith(json.dumps(selector, sort_keys=True))
            ):
                continue
            print(f"{name} {raw!r} -> {result}")
            if result.startswith("{"):
                err = json.loads(result)["error"]
                require((err["code"], err["message"]) == (-32602, "Invalid params"), result)
                counts[0] += 1
            else:
                bit = result.rsplit(", full ", 1)[1]
                require(bit in ("0", "1"), result)
                counts[1 + int(bit)] += 1
        require(counts == [10, 1, 4], (method, counts))
        print(f"{method} refused={counts[0]} false={counts[1]} true={counts[2]}")


if __name__ == "__main__":
    root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path.cwd()
    with (root / "artifacts/node/115/hl-node").open("rb") as binary:
        static(binary)
    vectors(root / "research/work-items/RE-012-i11361-evm-read-params/vectors.json")
