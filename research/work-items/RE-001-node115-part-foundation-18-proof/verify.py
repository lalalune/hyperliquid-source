"""RE-001 #3906. Static #115 caller plus offline source-only comparisons."""
import hashlib
import itertools
import math
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone as cs
from capstone.x86 import X86_OP_MEM, X86_REG_RIP

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CALLER = 0x15642f0
SUB = 0x5c84210
NOW = 0x5c842e0
SRC = ROOT / "src/node115-timespec-difference/src/lib.rs"


def need(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def inspect(data):
    need(digest(data) == SHA, "wrong node")
    print("RE-001 #3906 Linux AMD64 #115", SHA, "capstone", cs.__version__, flush=True)
    secs = sections(data)
    _, frames = eh_frame_records(data, secs)

    def read(va, size):
        s, = [s for s in secs if s["type"] != 8 and
              s["address"] <= va and va + size <= s["address"] + s["size"]]
        offset = s["offset"] + va - s["address"]
        return data[offset:offset + size]

    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    refs = {}
    for start, size in [(CALLER, 165), (SUB, 198), (NOW, 201)]:
        frame, = [f for f in frames if f["start"] < start + size and start < f["end"]]
        need((frame["start"], frame["end"]) == (start, start + size), "FDE")
        body = read(start, size)
        print("FDE", hex(frame["fde"]), "CIE", hex(frame["cie"]),
              hex(start), hex(start + size), digest(body), flush=True)
        if start == NOW:
            continue
        ins = {i.address: i for i in md.disasm(body, start)}
        need(b"".join(bytes(i.bytes) for i in ins.values()) == body, "decode")
        todo = [start]
        seen = set()
        while todo:
            pc = todo.pop()
            if pc in seen:
                continue
            seen.add(pc)
            i = ins[pc]
            if i.group(cs.CS_GRP_JUMP):
                todo.append(i.operands[0].imm)
            # The subtraction overflow block ends in an indirect call.
            if i.mnemonic != "ret" and pc != 0x5c842d0:
                todo.append(pc + i.size)
        need(seen == set(ins), "unreached instruction")
        for pc, i in ins.items():
            print(f"{pc:x} {bytes(i.bytes).hex():18} {i.mnemonic} {i.op_str}".rstrip(), flush=True)
            for op in i.operands:
                if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                    va = pc + i.size + op.mem.disp
                    if start == CALLER or pc == 0x5c842ac:
                        refs[pc] = read(va, op.size)
                        print(f"  -> {va:x} {refs[pc].hex()}", flush=True)
        if start == CALLER:
            calls = {pc: i.operands[0].imm for pc, i in ins.items() if i.mnemonic == "call"}
            need(calls == {0x1564301: NOW, 0x1564324: SUB}, "caller xrefs")
            need(ins[0x1564335].operands[0].imm == 0x1564349, "tag branch")
        else:
            need(ins[0x5c8429d].operands[0].imm == SUB, "swap recursion")
            need(ins[0x5c842d0].mnemonic == "call", "terminal call")
    need(int.from_bytes(refs[0x5c842ac], "little") == 1, "direction mask")
    return refs


def double(raw):
    return struct.unpack("<d", raw)[0]


def expected(row, refs):
    a, n, b, m = row
    delta = (a - b) * 10**9 + n - m
    seconds, ns = divmod(max(0, delta), 10**9)
    # UNPCKLPS interleaves low/high u32 halves with two exponent dwords.
    exponents = refs[0x1564358]
    biases = refs[0x156435f]
    words = seconds.to_bytes(8, "little")
    lanes = [double(words[j:j+4] + exponents[j:j+4]) - double(biases[2*j:2*j+8])
             for j in (0, 4)]
    result = ns / double(refs[0x1564373]) + (lanes[1] + lanes[0])
    return struct.pack(">d", result).hex()


def compare(refs):
    need(double(refs[0x1564337]) == double(refs[0x156437f]) == math.inf, "guard")
    stamps = list(itertools.product(
        [-(1 << 63), -(1 << 53), -1, 0, 1, (1 << 32) - 1, 1 << 32,
         (1 << 53) - 1, 1 << 53, (1 << 53) + 1, (1 << 53) + 3, (1 << 63) - 1],
        [0, 1, 499999999, 500000000, 500000001, 999999999]))
    rows = [a + b for a in stamps for b in stamps]
    inputs = "".join(" ".join(map(str, row)) + "\n" for row in rows).encode()
    bits = [expected(row, refs) for row in rows]
    rust = ["rustc", "+1.95.0"]
    print(subprocess.check_output(rust + ["-V"]).decode().strip(), "lib", digest(SRC.read_bytes()), flush=True)
    print("elapsed", digest(SRC.with_name("elapsed.rs").read_bytes()), flush=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        lib = Path(tmp) / "libelapsed.rlib"
        probe = Path(tmp) / "probe"
        for opt in ("0", "3"):
            cmd = rust + ["--edition=2024", "-C", "opt-level=" + opt]
            subprocess.run(cmd + ["--crate-type=rlib", "--crate-name=node115_timespec_difference",
                                  SRC, "-o", lib], check=True)
            subprocess.run(cmd + [PACKET / "probe.rs", "--extern",
                                  f"node115_timespec_difference={lib}", "-o", probe], check=True)
            raw = subprocess.check_output([probe], input=inputs)
            actual = raw.decode().splitlines()
            need(actual == bits, "caller discrepancy")
            print("opt", opt, "bit-exact cases", len(bits), "output", digest(raw), flush=True)
    for row in [(0, 0, -1, 999999999), (0, 0, 0, 1), (2**53+1, 999999999, 0, 0),
                (2**63-1, 999999999, -2**63, 0)]:
        print(row, actual[rows.index(row)], flush=True)
    # Corrupt a copy of each actual operand after authentication. Compare
    # again to the same compiled outputs without an identity check shortcut.
    for pc, byte in [(0x1564373, 6), (0x1564358, 4)]:
        damaged = bytearray(refs[pc])
        damaged[byte] ^= 1
        changed = refs.copy()
        changed[pc] = bytes(damaged)
        count = sum(expected(row, changed) != got for row, got in zip(rows, actual))
        need(count > 0, "undetected damaged operand")
        print("rejected", hex(pc), damaged.hex(), "mismatches", count, flush=True)


if __name__ == "__main__":
    (ROOT / "work").mkdir(exist_ok=True)
    compare(inspect((ROOT / "artifacts/node/115/hl-node").read_bytes()))
