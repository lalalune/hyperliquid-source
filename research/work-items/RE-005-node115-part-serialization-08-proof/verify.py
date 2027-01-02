"""Offline arm-2 differential. Run from the repository root without -O."""
import hashlib
import json
import struct
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

import capstone as cs
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_OP_IMM
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

PACKET = Path(__file__).resolve().parent
SEALED = PACKET.parent / "RE-005-four-word-prefix-115"
SRC = Path("src/node115-four-word-prefix")
TARGET = Path("artifacts/node/115/hl-node")
MAX = (1 << 64) - 1
INNER = 0x2ce1730
CALLER = 0x2e466b0


def authenticate(path, digest):
    if not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        raise ValueError("digest must be 64 lowercase hex chars")
    assert hashlib.sha256(path.read_bytes()).hexdigest() == digest
    print(path.name, digest)


def inspect():
    authenticate(TARGET, "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    with TARGET.open("rb") as f:
        elf = ELFFile(f)

        def read(va, size):
            f.seek(next(elf.address_offsets(va, size)))
            data = f.read(size)
            assert len(data) == size
            return data

        code = {}
        assert read(0xca6ed8 + 8, 9) == bytes.fromhex("017a5200017810011b")
        for record, start, end in [(0xd8c468, INNER, 0x2ce198a),
                                   (0xd9964c, CALLER, 0x2e469a9)]:
            # #115 zR CIE, PC-relative sdata4 initial location.
            size, back, rel, span = struct.unpack("<IIiI", read(record, 16))
            assert record + 4 - back == 0xca6ed8 and size >= 12
            assert record + 8 + rel == start and start + span == end
            body = read(start, span)
            ins = list(md.disasm(body, start))
            assert sum(i.size for i in ins) == span and ins[-1].mnemonic == "ret"
            pcs = {i.address for i in ins}
            for i in ins:
                if i.group(cs.CS_GRP_JUMP):
                    assert i.operands[0].type == X86_OP_IMM and i.operands[0].imm in pcs
            print(f"FDE {record:#x} {start:#x}..{end:#x}", span, len(ins),
                  hashlib.sha256(body).hexdigest())
            code.update((i.address, i) for i in ins)
        assert code[0x2e46771].operands[0].imm == INNER
        assert code[0x2e466e6].op_str == "eax, 2"
        assert code[0x2e466e9].mnemonic == "jne" and code[0x2e466e9].size == 6
        for pc, name in [(0x2e46971, b"core::option::Option<node::gossip_rpc::GossipStatus>"),
                         (0x2ce1926, b"core::option::Option<l1::node_types::round::Round>")]:
            i = code[pc]
            addr = pc + i.size + i.operands[1].mem.disp
            assert read(addr, len(name)) == name
            print(hex(pc), hex(addr), name.decode())
        for pc in (0x2ce1749, 0x2ce1768, 0x2ce1788, 0x2ce17a8, 0x2ce1843):
            assert code[pc].op_str == "0x2cd7ac0"
        return code


# Interpret only the selected straight-line blocks and their direct branches.
# The nested call uses pinned logical rows, with a distinct opaque error payload.
STATE, STACK, OUT, DATA = 128, 256, 384, 512
ALIASES = {"sil": "rsi", "esi": "rsi", "edi": "rdi", "ecx": "rcx", "edx": "rdx",
           "r8d": "r8", "r8w": "r8", "r9b": "r9", "r9d": "r9", "r10d": "r10"}


def project(code, visited, data, limit, charge, nested):
    mem = bytearray([0xa5]) * DATA + data
    regs = dict(r14=STATE, rbx=OUT, rsp=STACK)
    struct.pack_into("<5Q", mem, STATE, limit is not None, limit or 0, DATA, len(data), charge)
    pc = 0x2e466ef
    payload = None
    for _ in range(100):
        i = code[pc]
        visited.add(pc)
        pc += i.size
        regs["rip"] = pc
        op = i.mnemonic
        args = i.operands

        def reg(r):
            name = i.reg_name(r)
            return ALIASES.get(name, name)

        def addr(a):
            assert not a.mem.index
            return regs[reg(a.mem.base)] + a.mem.disp

        def get(a):
            mask = (1 << (8 * a.size)) - 1
            if a.type == X86_OP_IMM:
                return a.imm & mask
            if a.type == X86_OP_REG:
                return regs.get(reg(a.reg), 0) & mask
            assert a.type == X86_OP_MEM and 0 <= addr(a) <= len(mem) - a.size
            return int.from_bytes(mem[addr(a):addr(a)+a.size], "little")

        if op in ("mov", "movzx", "inc", "dec", "lea", "xor"):
            dst = args[0]
            if op in ("inc", "dec"):
                val = get(dst) + (1 if op == "inc" else -1)
            elif op == "lea":
                val = addr(args[1])
            elif op == "xor":
                val = get(dst) ^ get(args[1])
            else:
                val = get(args[1])
            if dst.type == X86_OP_MEM:
                mem[addr(dst):addr(dst)+dst.size] = val.to_bytes(dst.size, "little")
            else:
                key = reg(dst.reg)
                high = regs.get(key, 0) & ~255 if dst.size == 1 else 0
                regs[key] = high | val
        elif op in ("cmp", "test"):
            a, b = map(get, args)
            equal = a == b if op == "cmp" else (a & b) == 0
            above_equal = a >= b
        elif op in ("je", "jne", "jae", "jmp"):
            if {"je": equal, "jne": not equal, "jae": above_equal, "jmp": True}[op]:
                pc = get(args[0])
        elif op == "call":
            assert get(args[0]) == INNER and (regs["rdi"], regs["rsi"]) == (STACK, STATE)
            (h, lim, initial), (result, consumed, charged) = nested
            assert lim == limit and bytes.fromhex(h) == data[1:]
            assert struct.unpack_from("<3Q", mem, STATE+16) == (DATA+1, len(data)-1, initial)
            struct.pack_into("<3Q", mem, STATE+16, DATA+1+consumed, len(data)-1-consumed, charged)
            if result[0] == "ok":
                _, words, tail = result
                struct.pack_into("<6Q", mem, STACK, tail is not None, tail or 0, *words)
            else:
                struct.pack_into("<Q", mem, STACK, 2)
                mem[STACK+8:STACK+40] = bytes(range(32))
                payload = " ".join(map(str, result))
        elif op == "add" and i.address == 0x2e469a1:
            assert regs["rax"] == OUT
            break
        else:
            raise AssertionError(hex(i.address))
    else:
        raise AssertionError("no epilogue")
    tag, tail, *words = struct.unpack_from("<6Q", mem, OUT)
    if tag == 5:
        assert mem[OUT+40:OUT+48] == b'\xa5'*8
        if payload is not None:
            assert mem[OUT+8:OUT+40] == bytes(range(32))
            value = payload
        elif mem[OUT+8] == 5:
            assert words[:2] == [0x5eb225, 52]
            value = f"presence {int.from_bytes(mem[OUT+12:OUT+16], 'little')}"
        elif mem[OUT+8] == 2:
            value = "marker limit"
        else:
            assert mem[OUT+8] == 0 and words[0] == 1
            value = "marker end 1"
    elif tag == 2:
        value = "absent"
    else:
        assert tag in (0, 1)
        value = "ok " + " ".join(map(str, words)) + " " + (str(tail) if tag else "-")
    cursor, left, final = struct.unpack_from("<3Q", mem, STATE+16)
    assert cursor + left == len(mem)
    return f"{value},{cursor-DATA}:{final}"


def cases():
    authenticate(SEALED / "inputs.jsonl", "9049992e3a04dcdff95500112c428da77239a0be18035ccbc70f470c70bf0832")
    authenticate(SEALED / "expected.jsonl", "4e7e41d0f9eb2a271522d560a082c561c0be48b97f773482727d2ae7ffcb9e0b")
    for marker in range(256):
        if marker != 1:
            yield bytes([marker, 0xaa]), 5, 4, None
    for limit, charge in [(None, MAX), (4, 4), (5, 4), (MAX, MAX), (MAX, MAX-1)]:
        for data in (b"", b"\x00\x99", b"\xff\x99"):
            yield data, limit, charge, None
    with (SEALED / "inputs.jsonl").open() as inputs, (SEALED / "expected.jsonl").open() as outputs:
        for row, expected in zip(map(json.loads, inputs), map(json.loads, outputs), strict=True):
            h, limit, charge = row
            if limit is None or 0 < charge <= limit:
                yield b"\x01" + bytes.fromhex(h), limit, charge - int(limit is not None), (row, expected)


def run():
    print("RE-005 #3907 serialization-08", cs.__version__)
    code = inspect()
    visited, rows, answers = set(), [], []
    samples = list(cases())
    for data, limit, charge, nested in samples:
        answer = project(code, visited, data, limit, charge, nested)
        rows.append(f"{data.hex()},{'-' if limit is None else limit},{charge}\n")
        answers.append(answer)
    # Change the decoded compare immediate in a private copy. A real present
    # success must now take the caller's invalid-marker path before the call.
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    pc = 0x2e46762
    assert code[pc].bytes.hex() == "83ff01"
    mutant = dict(code)
    mutant[pc] = next(md.disasm(code[pc].bytes[:2] + b"\x02", pc))
    idx = next(j for j, answer in enumerate(answers) if answer.startswith("ok "))
    case = samples[idx]
    changed = project(mutant, set(), *case)
    assert changed.startswith("presence 1,1:") and changed != answers[idx]
    print("cmp mutation 1->2", rows[idx].strip(), answers[idx], "=>", changed)
    for pc in sorted(visited | {0x2e466e6, 0x2e466e9, 0x2ce1926, 0x2ce1971}):
        i = code[pc]
        print(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
    print("paths", Counter(a.split(',')[0].split()[0] for a in answers))
    for idx in (0, 1, 254, 255, 258, 261, 264, 267):
        print(rows[idx].strip(), "=>", answers[idx])
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        out = Path(tmp)
        rust = ["rustc", "+1.95.0"]
        print(subprocess.check_output(rust + ["-Vv"], text=True).strip())
        flags = ["-O", "-C", "overflow-checks=yes", "-L", tmp]
        for name, path, edition in [
            ("node115_u64_reader_state", SRC.parent / "node115-u64-reader-state/lib.rs", "2024"),
            ("node115_four_word_prefix", SRC / "lib.rs", "2021"),
            ("optional_status", SRC / "optional_status.rs", "2021"),
        ]:
            lib = out / f"lib{name}.rlib"
            subprocess.run(rust + flags + ["--edition", edition, "--crate-type", "rlib",
                           "--crate-name", name, str(path), "-o", lib], check=True)
            flags.extend(["--extern", f"{name}={lib}"])
        probe = out / "probe"
        subprocess.run(rust + flags + ["--edition", "2021", PACKET / "probe.rs", "-o", probe], check=True)
        actual = subprocess.check_output([probe], text=True, input="".join(rows)).splitlines()
        for row, got, want in zip(rows, actual, answers, strict=True):
            assert got == want, (row, got, want)
        print("matched", len(actual), "unique", len(set(rows)), "visited", len(visited),
              "results sha256", hashlib.sha256("\n".join(actual).encode()).hexdigest())


if __name__ == "__main__":
    run()
