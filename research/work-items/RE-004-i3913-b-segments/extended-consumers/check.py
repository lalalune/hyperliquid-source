"""Differential for two incoming paths using branch immediates from #115."""
from pathlib import Path
import json
import subprocess
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from verify import ROOT, SHA, require, sha, fde_extents, sections

# Selected contiguous spans inside two larger functions, exclusive ends.
SPANS = [(0x55cfb29, 0x55cfbb6), (0x560c294, 0x560c350), (0x560c3c2, 0x560c3e5)]
FRAMES = [(0x55cfa30, 0x55cfe8b), (0x560b9f0, 0x560c76b),
          (0x4716880, 0x471694d), (0x5ab80d0, 0x5ab823b)]


def decode(spans):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    code = {}
    for (lo, hi), raw in zip(SPANS, spans):
        pos = lo
        for ins in md.disasm(raw, lo):
            code[ins.address] = ins
            pos += ins.size
        require(pos == hi, "instruction boundary")

    def constant(pc, mnemonic, prefix):
        ins = code[pc]
        require(ins.mnemonic == mnemonic and ins.op_str.startswith(prefix), hex(pc))
        return ins.operands[-1].imm & ((1 << 64) - 1)

    for tag, start, offset, maps in [(0x55cfb6b, 0x55cfb73, 0x50, "r15"),
                                     (0x560c2de, 0x560c302, 0xb0, "r14")]:
        def stack(off):
            return f"[rsp + {offset + off:#x}]"

        require(code[tag].op_str == f"byte ptr {stack(48)}, 1" and code[tag].mnemonic == "mov", "leading")
        for pos, op, operands in [
            (0, "mov", f"qword ptr {stack(0)}, 1"),
            (1, "mov", f"qword ptr {stack(8)}, rax"),
            (2, "mov", f"qword ptr {stack(16)}, 0"),
            (3, "mov", f"qword ptr {stack(32)}, 0"),
            (4, "lea", f"rdi, {stack(0)}"),
            (5, "xor", "esi, esi"),
            (6, "mov", f"rdx, {maps}"),
        ]:
            ins = code[start]
            require((ins.mnemonic, ins.op_str) == (op, operands), f"descriptor {pos}")
            start += ins.size
        require(start in (0x55cfb9d, 0x560c33b), "descriptor call")
    for pc in (0x55cfb66, 0x560c2d4):
        require(constant(pc, "call", "") == 0x4716880, "lookup")
    for pc in (0x55cfb9d, 0x560c33b):
        require(constant(pc, "call", "") == 0x5ab80d0, "fold")
        require(code[pc-5].mnemonic == "xor" and code[pc-5].op_str == "esi, esi", "seed")
    require(constant(0x55cfba8, "jbe", "") == 0x55cfbb6, "upper branch")
    require(constant(0x560c346, "jae", "") == 0x560c3c2, "lower branch")
    require(constant(0x560c34b, "jmp", "") == 0x560c3e5, "low join")
    for pc, op in [(0x560c348, "xor r9d, r9d"), (0x560c3cc, "mul rcx"),
                   (0x560c3dd, "cmovb r9, rdx")]:
        require(code[pc].mnemonic + " " + code[pc].op_str == op, "operation")
    cap = constant(0x560c3d3, "cmp", "rdx, ")
    require(cap == constant(0x560c3d7, "mov", "r9d, "), "cap")
    return (constant(0x55cfba2, "cmp", "rax, "), constant(0x55cfbaa, "mov", "word ptr [r13]"),
            constant(0x560c340, "cmp", "rax, "), constant(0x560c3c2, "movabs", "rcx, "),
            constant(0x560c3cf, "shr", "rdx, "), cap, constant(0x560c3e1, "add", "r9, "))


def main():
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha(image) == SHA, "digest")
    section, = [s for s in sections(image) if s["name"] == ".text"]
    _, frames, _ = fde_extents(image)
    known = {r["start"]: r for r in frames if r["section"] == ".text"}
    for start, end in FRAMES:
        require(known[start]["end"] == end, "FDE")
    delta = section["offset"] - section["address"]
    spans = [image[a+delta:b+delta] for a, b in SPANS]
    ceiling, code, floor, mul, shift, cap, base = decode(spans)
    for i, pc in [(0, 0x55cfba8), (1, 0x560c346), (0, 0x55cfb9e),
                  (1, 0x560c33c), (2, 0x560c3df), (0, 0x55cfb72), (1, 0x560c309)]:
        bad = list(map(bytearray, spans))
        bad[i][pc - SPANS[i][0]] ^= 1
        try:
            decode(bad)
        except ValueError:
            continue
        raise ValueError(f"mutation accepted at {pc:x}")

    unit = 10**10
    maximum = (1 << 64) - 1
    # Reciprocal rounds up. Bound the residue and excess over the full domain.
    scale = 1 << (64 + shift)
    excess = unit * mul - scale
    require(0 <= excess and maximum * excess < scale, "rounding bound")
    points = {0, maximum, 1 << 63}
    for center in [floor, ceiling] + [i * unit for i in range(1, cap + 2)]:
        points.update((center - 1, center, center + 1))
    rows = []
    for value in sorted(points):
        rows.append((value, 0, None))
        rows.append((value % 2, value // 2, [2, 3, 2]))
    rows.extend([(maximum, 1, [2]), (floor // 2, 0, [1]), (ceiling, 1, [2]), (floor, 0, [])])
    inputs, expected = [], []
    for user, child, keys in rows:
        total = min(maximum, user + sum({1: user, 2: child}.get(k, 0) for k in keys or []))
        q = ((total * mul) >> 64) >> shift
        expected.append(f"{0 if total <= ceiling else code} {0 if total < floor else base + min(cap, q)}")
        fields = [user, child] + ([] if keys is None else [len(keys), *keys])
        inputs.append(" ".join(map(str, fields)))
    for exe in sys.argv[1:]:
        run = subprocess.run([exe], text=True, input="\n".join(inputs)+"\n", capture_output=True, check=True)
        require(run.stdout.splitlines() == expected, exe)
        print(run.stderr, end="", file=sys.stderr)
    require(len(sys.argv) == 3, "need debug and release")
    print(json.dumps(dict(node=SHA, frames=[(a, b, known[a]["fde"]) for a,b in FRAMES],
                          spans={hex(a):v.hex() for (a,_),v in zip(SPANS,spans)},
                          constants=decode(spans), excess=excess, rejected=7, count=len(rows),
                          inputs_and_results=[a+" -> "+b for a,b in zip(inputs,expected)]), indent=2))


if __name__ == "__main__":
    main()
