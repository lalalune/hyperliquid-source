"""Static #115 named checkpoint enum and flag dispatch. No target execution."""
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "frame", HERE.parent / "named-checkpoint/verify.py")
frame = importlib.util.module_from_spec(spec)
spec.loader.exec_module(frame)
elf, require = frame.elf, frame.require

FIELDS = {"chn": 0xb9a, "pdl": 0xb98, "hcm": 0xb99, "spot_disabled": 0x42ac,
          "evm_enabled": 0x42ad, "hip3_no_cross": 0x42ae, "dex_abstraction_enabled": 0x42af}
STRING = (0x57cf860, 0x25e8750)
MARKER = (0x57d0b20, 0x25eab50)


def rip(ins):
    require(ins.mnemonic == "lea" and "[rip " in ins.op_str, "expected literal address")
    return ins.address + ins.size + ins.disp


def literal(t, ops, pos, string):
    ptr = rip(ops[pos])
    require(ops[pos].op_str.startswith("rsi,"), "string register")
    j = pos + 1
    if ops[j].mnemonic == "jmp":
        j = next(k for k, i in enumerate(ops) if i.address == ops[j].operands[0].imm)
    require(ops[j].mnemonic == "mov" and ops[j].op_str.startswith("edx, ")
            and ops[j+1].op_str == "rdi, r14" and ops[j+2].mnemonic == "call"
            and ops[j+2].op_str == hex(string), "literal dispatch")
    return t.read(ptr, ops[j].operands[1].imm).decode("ascii")


def variants(t, ops, key, string):
    pos = {i.address: j for j, i in enumerate(ops)}
    code = [i.mnemonic + " " + i.op_str for i in ops]
    j = code.index(f"call {string:#x}")
    require(literal(t, ops, j-3, string) == key and "mov ebp, edx" in code[:j], "enum key")
    if key == "chn":
        k = code.index("movzx eax, bpl", j)
        require(code[k+2:k+5] == ["movsxd rax, dword ptr [rcx + rax*4]",
                                  "add rax, rcx", "jmp rax"], "jump table")
        base = rip(ops[k+1])
        targets = [base + d for d in struct.unpack("<4i", t.read(base, 16))]
        expected = ["Local", "Sandbox", "Testnet", "Mainnet"]
    else:
        k = code.index("test bpl, bpl", j)
        m = code.index("cmp eax, 1", k)
        require(ops[k+1].mnemonic == "je" and code[k+2] == "movzx eax, bpl"
                and ops[m+1].mnemonic == "jne", "mode branches")
        targets = [ops[k+1].operands[0].imm, ops[m+2].address, ops[m+1].operands[0].imm]
        expected = ["disabled", "reduceOnly", "enabled"]
    names = []
    for address in targets:
        p = pos[address]
        names.append(literal(t, ops, p + (ops[p].mnemonic == "movabs"), string))
    require(names == expected, "enum order")
    return names


def check_flag(code, reg, marker):
    j = code.index("or bpl, 0xc2")
    require(f"mov ebp, {reg}" in code[:j] and
            code[j+1:j+3] == ["movzx edi, bpl", f"call {marker:#x}"] and
            code[j+5:j+8] == ["mov rcx, qword ptr [r14 + 8]",
                              "mov byte ptr [rcx + r12], al",
                              "inc qword ptr [r14 + 0x10]"], "boolean write")


def evidence(t):
    functions = {}

    def decode(start):
        body = t.body(start)
        functions[hex(start)] = [len(body), elf.sha(body)]
        return t.disassemble(start, body)

    def code(start):
        return [i.mnemonic + " " + i.op_str for i in decode(start)]

    for marker, string in zip(MARKER, STRING):
        require(code(marker)[:6] == ["mov eax, edi", "movzx ecx, al", "lea edx, [rcx - 0xc0]",
                                    "cmp edx, 0x20", f"jae {marker+17:#x}", "ret "], "marker range")
        string_code = code(string)
        k = string_code.index("mov bl, 0xa0")
        require(string_code[9] == "cmp edx, 0x20" and string_code[k-1].startswith("jae ")
                and f"call {marker:#x}" in string_code and
                "or sil, 0xa0" in code(marker), "fixstr")
    require("call 0x2c6bee0" in code(0x22ebdc0) and
            "call 0x2a8b860" in code(0x2c6bee0), "alternate writer")
    writers = {}
    for start, state, shift, alt, keys in (
        (0x5480950, "r15", 0, False, list(FIELDS)),
        (0x5481900, "r15", 0xb70, False, list(FIELDS)),
        (0x2a8b860, "r15", 0, True, list(FIELDS)[:3]),
        (0x2c6bee0, "r14", 0, True, list(FIELDS)[3:]),
    ):
        ops = decode(start)
        rows = []
        for key in keys:
            enum = key in ("chn", "hcm")
            local = alt and key == "pdl"
            reg = "edx" if enum or local else "r8d"
            wide = alt and key in ("pdl", "spot_disabled")
            opcode = f"mov {reg}, dword" if wide else f"movzx {reg}, byte"
            offset = FIELDS[key] + shift
            j, = [j for j, i in enumerate(ops) if i.mnemonic + " " + i.op_str ==
                  f"{opcode} ptr [{state} + {offset:#x}]"]
            call = ops[j + (3 if enum or local else 5)]
            require(call.mnemonic == "call", "value call")
            addr = call.operands[0].imm
            helper = decode(addr)
            instr = code(addr)
            row = [key, hex(offset), hex(ops[j].address), ops[j].size, hex(call.address), hex(addr)]
            if enum:
                row.append(variants(t, helper, key, STRING[alt]))
            else:
                if local:
                    k = instr.index(f"call {STRING[alt]:#x}")
                    require(literal(t, helper, k-3, STRING[alt]) == key, "local key")
                else:
                    require(ops[j+1].op_str.startswith("rdx, ") and
                            ops[j+3].op_str.startswith("ecx, ") and
                            t.read(rip(ops[j+1]), ops[j+3].operands[1].imm) == key.encode(),
                            "flag key")
                check_flag(instr, reg, MARKER[alt])
            rows.append(row)
        writers[hex(start)] = rows
    return dict(target_sha256=elf.SHA, functions=functions, writers=writers)


if __name__ == "__main__":
    data = evidence(elf.Target())
    require(data == json.loads((HERE / "records.json").read_bytes()), "record drift")
    print(elf.SHA, len(data["functions"]), "FDEs, 21 value dispatches across 3 writer paths")
