"""Static #115 caller interpretation and independent Rust differential."""
import argparse
import hashlib
import importlib.util
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CRATE = ROOT / "src/node115-varint-buffer-writer"
ROWS = CRATE / "tests/three_blocks.tsv"
SPEC = importlib.util.spec_from_file_location(
    "writer", HERE.parent / "RE-005-node115-varint-cstring-emulation/verify.py")
w = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(w)
x = w.x
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x5B3E0B0, 0x5B3E2F9
WORDS = [(250, 251), (65535, 65536), (0xffffffff, 1 << 32)]
BLOCKS = [bytes((71*i + 13*j + j//256) % 256 for j in range(2048)) for i in range(3)]
SOURCE = b"".join(block + struct.pack("<QQ", *words) for block, words in zip(BLOCKS, WORDS))


def check(condition, message):
    if not condition:
        raise ValueError(message)


class Caller(w.Rig):
    def take(self, size):
        self.requests.append(size)
        if len(self.requests) == self.refuse:
            return 0
        at = self.arena
        self.arena += (size + 15) & ~15
        check(self.arena <= x.HEAP_BASE + 0x10000, "arena")
        self.sizes[at] = size
        return at

    def memcpy(self, machine):
        self.copies.append((self.regs[x.RSI] - w.SOURCE, self.regs[x.RDX]))
        super().memcpy(machine)

    def step(self, row):
        if row.va == w.GROW:
            self.additional = self.regs[x.RDX]
        return super().step(row)

    def snapshot(self, cap, refuse):
        self.begin(refuse)
        self.copies = []
        self.real = {START, w.WRITE, w.GROW, w.FINISH_GROW}
        m = self.memory
        m.reset(0x10000)
        m.put_bytes(w.SOURCE, SOURCE)
        ptr = self.arena
        self.arena += (cap + 15) & ~15
        self.sizes[ptr] = cap
        m.put_bytes(ptr, b"\xc0\xc1")
        m.put_bytes(w.VEC, struct.pack("<QQQ", cap, ptr, 2))
        try:
            self.run(START, {x.RDI: w.OUT, x.RSI: w.SOURCE, x.RDX: w.VEC - 16})
            check(m.read(w.OUT, 8) == 8 and self.regs[x.RAX] == w.OUT, "result")
            status = "ok"
        except x.Panicked as exc:
            check(len(self.requests) == refuse and exc.args[0] == (1, self.requests[-1]), "fatal")
            status = "prefix" if self.additional == 1 else "payload"
        capacity, ptr, length = struct.unpack("<QQQ", m.bytes_at(w.VEC, 24))
        check(length <= capacity == self.sizes[ptr], "descriptor")
        check(m.bytes_at(w.SOURCE, len(SOURCE)) == SOURCE, "input changed")
        data = m.bytes_at(ptr, length)
        compact = data.hex()
        for name, block in zip("ABC", BLOCKS):
            compact = compact.replace(block.hex(), name)
        return status, capacity, ",".join(map(str, self.requests)), compact


def inspect(image):
    if image is None:
        raise ValueError("inspect requires an image")
    for start, end in [(START, END), (0x5822B90, 0x5822C44),
                       (w.WRITE, 0x5822B90), (w.GROW, 0x5963A9E), (w.FINISH_GROW, 0x5963739)]:
        check(image.exact_fde(start) == (start, end), "FDE")
    rel = image.relative()
    check(all(rel[k] == v for k, v in w.SLOTS.items()), "allocator bindings")
    check(w.import_name(image, w.MEMCPY_SLOT) == "memcpy", "copy slot")
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    at = image.offset(START)
    code = image.blob[at:at + END - START]
    ins = {i.address: i for i in md.disasm(code, START)}
    check(sum(i.size for i in ins.values()) == len(code), "decode")
    pending, reached, calls = [START], set(), []
    while pending:
        pc = pending.pop()
        if pc in reached:
            continue
        reached.add(pc)
        i = ins[pc]
        if i.group(cs.CS_GRP_JUMP):
            check(i.operands[0].type == cs.CS_OP_IMM, "indirect branch")
            pending.append(i.operands[0].imm)
        if i.mnemonic not in ("jmp", "ret"):
            pending.append(pc + i.size)
        if i.mnemonic == "call":
            op = i.operands[0]
            if op.type == cs.CS_OP_IMM:
                calls.append(op.imm)
            else:
                check(op.mem.base == cs.x86.X86_REG_RIP, "call base")
                calls.append(pc + i.size + op.mem.disp)
    check(reached == set(ins) and sorted(calls) == sorted(
        [w.WRITE]*6 + [w.GROW]*3 + [w.MEMCPY_SLOT]*3), "CFG or xrefs")
    print(f"caller {START:#x}..{END:#x} bytes={len(code)} instructions={len(ins)} sha256={hashlib.sha256(code).hexdigest()}")
    for i in ins.values():
        if i.mnemonic in ("call", "jbe", "jne", "jmp", "ret") or i.op_str.startswith(("rdx, qword", "edx,", "rax, 0x7ff")):
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    return set(ins)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = x.load_image(expected=SHA)
    print("RE-005 #115", SHA, "capstone", cs.__version__)
    ins = inspect(image)
    rig = Caller(image)
    lines = ["capacity\trefuse\tstatus\tfinal_capacity\trequests\tbytes"]
    # Both sides of each scalar and fixed copy commit, plus marker-only space.
    caps = {2}
    offset = 2
    for widths in ((1, 3), (3, 5), (5, 9)):
        for size in (*widths, 2048):
            caps.update((offset, offset + 1, offset + size - 1, offset + size))
            offset += size
    for cap in sorted(caps):
        ok = rig.snapshot(cap, 0)
        check(rig.copies == [(0, 2048), (2064, 2048), (4128, 2048)], "copy trace")
        for refusal in range(len(rig.requests) + 1):
            result = rig.snapshot(cap, refusal) if refusal else ok
            lines.append("\t".join(map(str, (cap, refusal, *result))))
    check(len(ins & rig.seen) == 127 and len(lines) == 77, "coverage drift")
    rows = "\n".join(lines) + "\n"
    print("capacities", len(caps), "rows", len(lines)-1, "caller visited", len(ins & rig.seen),
          "wire+prefix", offset, "tsv sha256", hashlib.sha256(rows.encode()).hexdigest())
    for addr, old, new in [(0x5B3E0CE, 0, 8), (0x5B3E130, 0, 1)]:
        check(image.blob[image.offset(addr)] == old, "mutation site")
        baseline = rig.snapshot(offset + 1, 0)
        mutant = Caller(image, {addr: new})
        changed = mutant.snapshot(offset + 1, 0)
        check((baseline[3] != changed[3]) if addr == 0x5B3E0CE else
              (baseline == changed and mutant.copies[0] == (0, 2049)), "mutation response")
        print(f"detected {addr:#x} {old:02x}->{new:02x} output_equal={baseline == changed} copies={mutant.copies}")
    if args.write:
        ROWS.write_text(rows)
    check(ROWS.read_text() == rows, "target fixture mismatch")
    for profile in ([], ["--release"]):
        cmd = ["cargo", "+1.95.0", "test", "--offline", "--locked", "-j2",
               "--manifest-path", "src/node115-varint-buffer-writer/Cargo.toml", *profile]
        print(" ".join(cmd), flush=True)
        subprocess.run(cmd, cwd=ROOT, check=True)
    print("Both profiles passed")


if __name__ == "__main__":
    main()
