"""Recheck the source-linked WalManager paths, branches and trace against node #115."""
from hashlib import sha256
import json
from pathlib import Path

import capstone
from abci_preflight_result115 import read_va
from elf_index import sections
from fde_extents import fde_extents
from object_destructor_5b3a0_115 import Holder, destruct


NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LINK = Path("research/work-items/RE-002-node115-rocksdb-snappy-source-link")
FUNCTIONS = {
    0x5d5b300: "5clearEv",
    0x5d5b3a0: "_ZN7rocksdb10WalManagerD2Ev",
    0x5d8479c: "unlikely._ZN7rocksdb6DBImplC2E",
    0x5d878f0: "_ZN7rocksdb6DBImplD2Ev",
    0x60d5170: "_ZN7rocksdb4port5MutexD2Ev",
}
# Only the constructor cleanup has a call to the standalone destructor.
INLINE = [(0x5d87ae7, 0x5d87bde), (0x5d88278, 0x5d88376)]
CALLS = [0x5d350c0, 0x60d5170, 0x63f0d80, 0x63f0a90, 0x63f0d80,
         0x5d350c0, 0x5d350c0, 0x5d350c0, 0x5d5b300, 0x63f0d80]


def decode(node, index):
    report = json.loads((LINK / "linked-comparison.json").read_bytes())
    if not (report["target_sha256"] == NODE):
        raise AssertionError()
    linked = (LINK / "linked-code.bin").read_bytes()
    records = {r["start"]: r for r in report["records"]}
    frames = {r["start"]: r for r in fde_extents(node)[1] if r["section"] == ".text"}
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    code = {}
    for a, label in FUNCTIONS.items():
        f, r = frames[a], records[a]
        if not ((r["fde"], r["end"]) == (f["fde"], f["end"])):
            raise AssertionError()
        n = f["end"] - a
        body = read_va(node, index, a, n, True)
        if not (body == linked[r["offset"]:r["offset"]+n]):
            raise AssertionError()
        if not (sha256(body).hexdigest() == r["sha256"]):
            raise AssertionError()
        symbol = next(b["symbol"] for b in r["builds"] if label in b["symbol"])
        instructions = list(decoder.disasm(body, a))
        if not (sum(i.size for i in instructions) == n):
            raise AssertionError()
        code.update((i.address, i) for i in instructions)
        print(hex(a), hex(f["end"]), hex(f["fde"]), n, r["sha256"], symbol)
    return code


def excerpt(code, start, end):
    pc = start
    rows = []
    while pc < end:
        i = code[pc]
        print(f"{pc:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
        rows.append(i)
        pc += i.size
    if not (pc == end):
        raise AssertionError()
    return rows


def check_path(code, start, end, inline):
    rows = excerpt(code, start, end)
    transfers = [i for i in rows if i.mnemonic in ("call", "jmp")]
    if not ([i.operands[0].imm for i in transfers] == CALLS):
        raise AssertionError()
    if not (transfers[-1].mnemonic == ("call" if inline else "jmp")):
        raise AssertionError()
    # Both optional tracer release outcomes converge on the mutex LEA.
    b = 0x1518 if inline else 0
    base = "rbx" if inline else "rbp"
    if not (rows[0].op_str == f"rdi, qword ptr [{'rbx' if inline else 'rdi'} + {b+0x160:#x}]"):
        raise AssertionError()
    if not (rows[1].op_str == "rdi, rdi" and rows[1].mnemonic == "test"):
        raise AssertionError()
    if not (rows[2].mnemonic == "je" and rows[2].operands[0].imm == rows[4].address):
        raise AssertionError()
    if not (rows[3] is transfers[0] and rows[5] is transfers[1]):
        raise AssertionError()
    if not (rows[4].mnemonic == "lea" and rows[4].op_str == f"rdi, [{base} + {b+0x110:#x}]"):
        raise AssertionError()
    if not (rows[6].op_str.endswith(f"[{base} + {b+0xe8:#x}]")):
        raise AssertionError()
    if inline:
        # Object-relative accesses in order. The node cursor is in RBP.
        offsets = [op.mem.disp - b for i in rows for op in i.operands
                   if op.type == capstone.CS_OP_MEM and i.reg_name(op.mem.base) == base]
        if not (offsets == [0x160, 0x110, 0xe8, 0xe0, 0xd8, 0xd8, 0x108, 0xf0, 0xe8,
                           0xe0, 0xd0, 0xc0, 0xb0, 0x58, 0x58, 0x88, 0x60]):
            raise AssertionError()
        if not (rows[-5].op_str == "rsi, qword ptr [rbx + 0x1578]"):
            raise AssertionError()
        if not (rows[-3].mnemonic == "je" and rows[-3].operands[0].imm == end):
            raise AssertionError()


def main():
    if not __debug__:
        raise RuntimeError("assertions required")
    node = Path("artifacts/node/115/hl-node").read_bytes()
    if not (sha256(node).hexdigest() == NODE):
        raise AssertionError()
    print("node #115", NODE, "capstone", capstone.__version__)
    index = sections(node)
    code = decode(node, index)
    lea, call = excerpt(code, 0x5d84898, 0x5d848a4)
    if not ((lea.mnemonic, lea.op_str) == ("lea", "rdi, [rbx + 0x1518]")):
        raise AssertionError()
    if not ((call.mnemonic, call.op_str) == ("call", "0x5d5b3a0")):
        raise AssertionError()
    check_path(code, 0x5d5b3ad, 0x5d5b4aa, False)
    for a, end in INLINE:
        check_path(code, a, end, True)
    excerpt(code, 0x5d5b36c, 0x5d5b396)
    if not (code[0x5d5b36c].op_str == "rax, qword ptr [r12 + 8]"):
        raise AssertionError()
    if not (code[0x5d5b37f].op_str == "0x63f0a90"):
        raise AssertionError()
    if not (code[0x5d5b492].op_str == "rsi, qword ptr [rbp - 0x28]"):
        raise AssertionError()
    if not (code[0x5d5b499].op_str == "0x5d5b4b0"):
        raise AssertionError()

    helper = excerpt(code, 0x60d5170, 0x60d5200)
    if not ([i.operands[0].imm for i in helper if i.mnemonic == "call"] == [
        0x63f17a0, 0x61d1f30, 0x63f1400, 0x63f0db0, 0x63f0bf0, 0x63f0d70]):
        raise AssertionError()
    for pc, expected in [(0x60d51c8, b"destroy mutex\0"), (0x60d51cf, b"pthread %s: %s\n\0")]:
        i = code[pc]
        addr = i.address + i.size + i.disp
        if not (read_va(node, index, addr, len(expected), False) == expected):
            raise AssertionError()
        print(hex(addr), repr(expected))
    test, cmp = code[0x60d518e], code[0x60d5195]
    if not ((test.mnemonic, test.reg_name(test.operands[0].reg)) == ("test", "eax")):
        raise AssertionError()
    if not ((cmp.mnemonic, cmp.reg_name(cmp.operands[0].reg)) == ("cmp", "eax")):
        raise AssertionError()
    if not ([(code[a].mnemonic, code[a].operands[0].imm) for a in (0x60d5193, 0x60d5198)] == [
        ("je", 0x60d519a), ("jne", 0x60d51b0)]):
        raise AssertionError()
    mask, other = test.operands[1].imm & 0xffffffff, cmp.operands[1].imm
    if not ((mask, other) == (0xffffffef, 110)):
        raise AssertionError()
    # Exhaust all low words, then probe the high bits and truncation.
    cases = [*range(65536), *(1 << i for i in range(16, 32)), -1, 1 << 32, (1 << 32)+110]
    for value in cases:
        eax = value & 0xffffffff
        returns = (eax & mask) == 0 or eax == other
        effects = destruct(Holder(nodes=["cache"]), mutex_result=value)
        if not (effects[0] == ("call", 0x60d5170, "+0x110")):
            raise AssertionError()
        if returns:
            if not (effects[1] == ("free_node", 0x63f0d80, 24, "cache")):
                raise AssertionError()
        else:
            if not (effects[1:] == [("abort", 0x63f0bf0, eax)]):
                raise AssertionError()
    print("verified mutex outcomes", len(cases), "returning EAX values 0, 16, 110")


if __name__ == "__main__":
    main()
