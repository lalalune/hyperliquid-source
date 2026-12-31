"""RE-001 / #3929, static ELF only. MIT."""
from hashlib import sha256
from pathlib import Path
import struct
import subprocess
import sys

import capstone

target = Path("artifacts/node/115/hl-node")
pin = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def require(ok, label):
    if not ok:
        raise ValueError(label)


def image(bounds):
    b = target.read_bytes()
    require(sha256(b).hexdigest() == pin, "digest")
    print("RE-001 #115", pin, sys.version.split()[0], "capstone", capstone.__version__, flush=True)
    with subprocess.Popen(["readelf", "-wf", target], stdout=subprocess.PIPE) as proc:
        for line in proc.stdout:
            if b" FDE " in line and b"pc=" in line:
                a, z = (int(i, 16) for i in line.split(b"pc=")[1].split(b".."))
                if a in bounds:
                    require(bounds.pop(a) == z, "extent")
                    body = b[a-4096:z-4096]
                    require(sum(i.size for i in md.disasm(body, a)) == z-a, "decode")
                    print(line.decode().strip(), sha256(body).hexdigest(), flush=True)
    require(proc.returncode == 0 and not bounds, "FDE")
    return b


def decode(b, a, end):
    rows = list(md.disasm(b[a-4096:end-4096], a))
    require(rows and rows[-1].address + rows[-1].size == end, "decode")
    return rows


def relative(b):
    return {slot: dest for slot, kind, dest in
            struct.iter_unpack("<QQq", b[0x6be8:0x16a8b0]) if kind == 8}


def audit(b, log):
    rel = relative(b)
    rows = {}
    for a, end in [(0x2b41f3a, 0x2b41f3f), (0x2b41f5d, 0x2b41ffa),
                   (0x2c7d5fb, 0x2c7d64f), (0x2c7d696, 0x2c7d709),
                   (0x38d810b, 0x38d81bd), (0x38d824e, 0x38d8298),
                   (0x38d8356, 0x38d837c), (0x38d7f31, 0x38d7f9b),
                   (0x38d8025, 0x38d8086), (0x1502dae, 0x1502dda),
                   (0x1502e07, 0x1502e4e), (0x1502e89, 0x1502e97)]:
        for i in decode(b, a, end):
            rows[i.address] = i
            if log:
                print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}", flush=True)

    def ref(pc):
        i = rows[pc]
        require(i.reg_name(i.operands[-1].mem.base) == "rip", "RIP")
        return pc + i.size + i.disp

    for pc, dest in [(0x2b41f75, 0x38d8240), (0x38d8292, 0x38d8100),
                     (0x2b41fbb, 0x38d7f20), (0x38d803d, 0x5c9cce0),
                     (0x38d8062, 0x15020f0), (0x38d8080, 0x1502da0),
                     (0x1502e91, 0x1535fd0), (0x2c7d5fe, 0x64f06c0),
                     (0x38d8117, 0x64f06c0), (0x2c7d6c6, 0x141e3a0),
                     (0x38d815e, 0x141e3a0)]:
        require(rel.get(ref(pc)) == dest, "binding")
        if log:
            print(f"{pc:x} [{ref(pc):x}] -> {dest:x}", flush=True)
    for pc, name in [(0x2b41f61, b"abci_state"), (0x38d813f, b"periodic_abci_states")]:
        slot = ref(pc)
        n, = struct.unpack_from("<Q", b, slot-0x2000+8)
        require(n == len(name) and b[rel[slot]:rel[slot]+n] == name, "descriptor")
        if log:
            print(f"{slot:x} -> {rel[slot]:x}", n, name, flush=True)
    for pc, val in [(0x2c7d634, b"rmp"), (0x2c7d63b, b"json"),
                    (0x2c7d6bf, b"\xc0\1.\xc0\0"),
                    (0x2c7d6f9, b"\xc0\x12/hyperliquid_data/\xc0\0"),
                    (0x38d8157, b"\xc0\6/data/\xc0\0"),
                    (0x38d81ab, b"\xc0\1/\xc0\1/\xc0\4.rmp\0"),
                    (0x1502e07, b"mv")]:
        require(b[ref(pc):ref(pc)+len(val)] == val, "template")
        if log:
            print(hex(ref(pc)), val, flush=True)
    key = rows[0x2c7d617].operands[1].imm.to_bytes(8, "little")
    key += rows[0x2c7d628].operands[1].imm.to_bytes(2, "little")
    require(key == b"abci_state" and rows[0x2c7d642].mnemonic == "cmove", "key")
    require(rows[0x2b41f68].op_str == "0x2c7d5f0" and
            rows[0x1502e49].op_str == "0x15b0450", "direct")

    # Follow qword lanes across both XMM and scalar moves, with distinct
    # namespaces for the callee's scratch, caller stack and persistent frame.
    def triple(label):
        return [label + "." + x for x in ("cap", "ptr", "len")]

    def put(base, offset, values):
        for j, v in enumerate(values):
            mem[base, offset+8*j] = v

    def moves(start, end):
        for i in decode(b, start, end):
            require(i.mnemonic in ("mov", "movups"), "transfer")
            dst, src = i.operands
            def loc(op):
                require(not op.mem.index, "index")
                return i.reg_name(op.mem.base), op.mem.disp
            if src.type == capstone.CS_OP_MEM:
                base, off = loc(src)
                values = [mem.get((base, off+j)) for j in range(0, src.size, 8)]
            else:
                values = regs[i.reg_name(src.reg)]
            if dst.type == capstone.CS_OP_MEM:
                put(*loc(dst), values)
            else:
                regs[i.reg_name(dst.reg)] = values

    mem, regs = {}, {}
    put("rsp", 0x58, triple("payload"))
    put("rsp", 0x70, triple("status"))
    moves(0x38d8356, 0x38d837c)
    pair = [mem["rbx", j] for j in range(0, 48, 8)]
    mem, regs = {}, {}
    put("rsp", rows[0x2b41f70].disp, pair)
    put("rbx", rows[0x2b41f5d].disp, triple("rolling"))
    moves(0x2b41f7b, 0x2b41fbb)
    args = [regs[r][0] for r in ("rdi", "rsi", "rdx", "rcx")]
    require(args == triple("rolling")[1:] + triple("payload")[1:], "path order")
    moves(0x2b41fd7, 0x2b41fe5)
    require(regs["r14"] + regs["r13"] == triple("status")[1:], "status")
    if log:
        print("utility", args, "continuation", regs["r14"] + regs["r13"], flush=True)
    for pc, operand in [(0x38d7f34, "r15, rdx"), (0x38d7f3a, "r12, rdi"),
                        (0x38d7f5d, "qword ptr [rsp + 0x10], r15"),
                        (0x38d802f, "rdi, r12"), (0x38d8037, "rdx, r13"),
                        (0x38d8048, "r14, qword ptr [rsp + 0x10]"),
                        (0x38d8074, "rdi, r13"), (0x38d807a, "rdx, r14"),
                        (0x1502e1c, "qword ptr [rsp + 0x40], r12"),
                        (0x1502e26, "qword ptr [rsp + 0x50], r14")]:
        require(rows[pc].op_str == operand, "fallback")


if __name__ == "__main__":
    data = bytearray(image({0x2b41b70: 0x2b43283, 0x2c7d5f0: 0x2c7d751,
                            0x38d8240: 0x38d8416, 0x38d8100: 0x38d823b,
                            0x38d7f20: 0x38d80f7, 0x1502da0: 0x1502f82}))
    audit(data, True)
    for pc, bit, reason in [(0x2b41fb6, 0x10, "path order"), (0x2b41f94, 0x18, "status"),
                            (0x2b41fbd, 8, "binding"), (0x2c7d619, 1, "key"),
                            (0x38d807c, 8, "fallback"), (0x1502e0a, 1, "template")]:
        data[pc-4096] ^= bit
        try:
            audit(data, False)
        except ValueError as err:
            require(str(err) == reason, str(err))
            print("rejected", hex(pc), reason, flush=True)
        else:
            raise AssertionError(hex(pc))
        data[pc-4096] ^= bit
