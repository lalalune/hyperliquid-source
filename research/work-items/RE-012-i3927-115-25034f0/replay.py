"""Run from the repository root with Python -I. Only reads the captured ELF."""
import hashlib
from pathlib import Path
import struct
import sys

import capstone as cs

BASE = 0x25034f0
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def require(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def rows(table):
    # Omitted LPStart, indirect pcrel type table, ULEB call-site fields.
    require(table[:5] == bytes.fromhex("ff9b5d0157"), "LSDA header")
    it = iter(table[5:92])

    def read(first):
        value, shift = first & 127, 7
        while first & 128:
            first = next(it)
            value |= (first & 127) << shift
            shift += 7
        return value

    for first in it:
        start = BASE + read(first)
        size, pad, action = [read(next(it)) for _ in range(3)]
        yield start, start + size, BASE + pad if pad else 0, action


def destination(ins, slots):
    op = ins.operands[0]
    if op.type == cs.CS_OP_IMM:
        return op.imm
    require(op.type == cs.CS_OP_MEM and ins.reg_name(op.mem.base) == "rip", "call")
    return slots[ins.address + ins.size + op.mem.disp]


events = {
    0x24a9f30: "read", 0x15516f0: "id", 0x635de30: "name",
    0x2ee4040: "slow", 0x24b6c20: "limit_a8", 0x63f0a50: "resume",
}


def trace(code, slots, pc, nonempty, last):
    # Interpret the two flag bytes and the three conditional cleanup branches.
    bpl = bl = zero = None
    out = []
    for _ in range(55):
        i = code[pc]
        pc += i.size
        m, s = i.mnemonic, i.op_str
        if m == "call":
            addr = destination(i, slots)
            if addr == 0x24ab4c0:
                out.append({0x25039b1: "clone", 0x2503a26: "limit_88"}[i.address])
            else:
                out.append(events[addr])
            if out[-1] == "resume":
                return " ".join(out)
            zero = None
        elif m == "test":
            v = {"rbx, rbx": nonempty, "bpl, bpl": bpl, "bl, bl": bl}[s]
            require(v is not None, "uninitialized flag")
            zero = not v
        elif m == "lock dec":
            require(s == "qword ptr [r13]", "counter")
            out.append("release")
            zero = last
        elif m in ("je", "jne", "jmp"):
            require(m == "jmp" or zero is not None, "condition")
            if m == "jmp" or zero == (m == "je"):
                pc = i.operands[0].imm
        elif m == "sete" and s == "bl":
            bl = zero
        elif m == "xor" and s == "ebx, ebx":
            bl = False
        elif m == "xor" and s == "ebp, ebp":
            bpl = False
        elif m == "mov" and s == "bpl, 1":
            bpl = True
        else:
            require(m in ("mov", "lea", "xor"), "unexpected instruction")
    raise ValueError("no resume")


def compare(table, code, slots, expected, verbose=False):
    got = {}
    for lo, hi, pad, action in rows(table):
        require(lo in code and hi in code and (not pad or pad in code), "boundary")
        if verbose:
            print(f"{lo:x}..{hi:x} pad={pad:x} action={action}")
        if not pad or action:
            continue
        for pc, ins in code.items():
            if lo <= pc < hi and ins.mnemonic == "call":
                require(pc not in got, "overlap")
                got[pc] = [trace(code, slots, pad, n, l) for n in range(2) for l in range(2)]
                if verbose:
                    print(f"  {pc:x} -> {destination(ins, slots):x}", *got[pc], sep=" | ")
    require(got == expected, "trace mismatch")


def main(root, model):
    expected = {}
    labels = ["", "clone", "read", "id", "name", "release", "slow", "limit_a8", "limit_88", "resume"]
    data = Path(model).read_bytes()
    require(len(data) == 396, "model extent")
    for pc, *cases in struct.iter_unpack("<I8s8s8s8s", data):
        expected[pc] = [" ".join(labels[v] for v in case.rstrip(b"\0")) for case in cases]
    require(len(expected) == 11, "site count")
    with (Path(root) / "artifacts/node/115/hl-node").open("rb") as f:
        require(hashlib.file_digest(f, "sha256").hexdigest() == NODE, "node")
        print("node", NODE)

        def get(offset, size):
            f.seek(offset)
            return f.read(size)

        # Fixed offsets for this digest only. Both CIE encodings are pcrel sdata4.
        pos = 0x111cf20
        fde = get(pos, 84)
        cie = get(pos + 4 - struct.unpack_from("<I", fde, 4)[0], 32)
        require(cie[8:14] == b"\x01zPLR\0" and cie[23:25] == b"\x1b\x1b", "CIE")
        delta, size, aug, ls = struct.unpack_from("<iIBi", fde, 8)
        require((pos + 8 + delta, size, aug) == (BASE, 1347, 4), "FDE")
        table = get(pos + 17 + ls, 97)
        body = get(BASE - 0x1000, size)
        print("FDE", fde.hex(), "LSDA", hex(pos + 17 + ls), table.hex())
        print("body", sha(body), "slow", sha(get(0x2ee3040, 473)))
        slots = {a: v for a, t, v in struct.iter_unpack("<QQq", get(0x6be8, 0x163cc8)) if t == 8}
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    code = {i.address: i for i in md.disasm(body, BASE)}
    require(sum(i.size for i in code.values()) == size, "decode")
    for pc, ins in code.items():
        if pc >= 0x250398b or pc in (0x2503504, 0x250352a, 0x250387e, 0x2503883):
            print(f"{pc:x} {ins.bytes.hex()} {ins.mnemonic} {ins.op_str}")
    compare(table, code, slots, expected, True)
    for label, offset, bit in [("pad interior", 7, 1), ("write to read pad", 48, 0x34)]:
        bad = bytearray(table)
        bad[offset] ^= bit
        try:
            compare(bad, code, slots, expected)
        except ValueError as exc:
            print("rejected", label, exc)
        else:
            raise ValueError("control accepted")
    print("PASS 11 sites x 4 branch combinations")


if __name__ == "__main__":
    main(*sys.argv[1:])
