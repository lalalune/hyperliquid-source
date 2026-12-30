"""Static #115 FDE and edge checks, plus independent Rust only."""
from hashlib import sha256
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
CRATE = ROOT / "src/node115-owned-cstring"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# .eh_frame addresses, selected PC and size. Both CIEs use pcrel sdata4.
FRAMES = [(0xca73b0, 0x141e960, 378), (0x13cd710, 0x5ca5760, 355),
          (0x103de60, 0x141e170, 225), (0xca71c4, 0x141e0e0, 130)]
SLOTS = {0x64df690: 0x141e170, 0x64df480: 0x6355830,
         0x64df588: 0x635a7a0, 0x64df6a0: 0x1680c30}


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def destination(i):
    op = i.operands[0]
    if op.type == X86_OP_IMM:
        return op.imm
    need(op.mem.base == X86_REG_RIP, "expected RIP")
    return i.address + i.size + op.mem.disp


def check_split(ins):
    i = ins[0x141e199]
    need(i.mnemonic == "jbe" and destination(i) == 0x141e1b4, "wrong shrink split")


def inspect(f):
    need(sha256(f.read()).hexdigest() == SHA, "wrong node")
    elf = ELFFile(f)
    print("RE-001 #3906 node115", SHA, "capstone", cs.__version__, flush=True)
    def read(va, size):
        off, = elf.address_offsets(va, size)
        f.seek(off)
        return f.read(size)

    rela = elf.get_section_by_name(".rela.dyn").data()
    found = {a: b for a, kind, b in struct.iter_unpack("<QQq", rela)
             if a in SLOTS and kind == 8}
    need(found == SLOTS, "RELA binding")
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = {}
    eh = elf.get_section_by_name(".eh_frame")
    for frame, start, size in FRAMES:
        length, back, delta, span = struct.unpack("<IIiI", read(frame, 16))
        need(eh["sh_addr"] <= frame < frame + 4 + length <=
             eh["sh_addr"] + eh["sh_size"], "frame bounds")
        need(frame + 4 - back in (0xca6ed8, 0x103d604), "CIE")
        need((frame + 8 + delta, span) == (start, size), "FDE extent")
        raw = read(start, size)
        body = {i.address: i for i in md.disasm(raw, start)}
        need(b"".join(i.bytes for i in body.values()) == raw, "decode gap")
        edges = [i for i in body.values() if i.group(cs.CS_GRP_JUMP)]
        for i in edges:
            need(destination(i) in body, "branch off boundary")
            if i.mnemonic != "jmp":
                need(i.address + i.size in body, "fallthrough")
        print(f"FDE {frame:x} {start:x}..{start+size:x}", len(body),
              "instructions", len(edges), "branches", sha256(raw).hexdigest(), flush=True)
        ins.update(body)

    for site, dest in [(0x141ea80, 0x64df690), (0x5ca584e, 0x64df690),
                       (0x5ca589b, 0x64df6a0), (0x141e1f0, 0x141e0e0),
                       (0x141e106, 0x64df588), (0x141e125, 0x64df480),
                       (0x141e1a9, 0x64df588)]:
        i = ins[site]
        need(i.mnemonic == "call" and destination(i) == dest, "call edge")
        print(f"{site:x} {i.bytes.hex()} call {dest:x} => {found.get(dest,dest):x}", flush=True)
    msg = ins[0x5ca587d]
    addr = msg.address + msg.size + msg.operands[1].mem.disp
    literal = read(addr, ins[0x5ca5896].operands[1].imm)
    need(literal == b"thread name may not contain interior null bytes", "literal")
    print(hex(addr), literal.decode(), flush=True)
    for a, b in [(0x5ca5769, 0x5ca577a), (0x5ca5790, 0x5ca579a),
                 (0x5ca583e, 0x5ca584e), (0x5ca585b, 0x5ca587d),
                 (0x141e17f, 0x141e19b), (0x141e1db, 0x141e206),
                 (0x141e0fb, 0x141e106)]:
        for pc, i in ins.items():
            if a <= pc < b:
                print(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip(), flush=True)
    check_split(ins)
    pc = 0x141e199
    corrupt = bytearray(ins[pc].bytes)
    corrupt[0] ^= 4  # jbe -> jb, losing the exact fit
    try:
        check_split({pc: next(md.disasm(corrupt, pc))})
    except ValueError as e:
        need(str(e) == "wrong shrink split", "unexpected error")
        print("rejected", corrupt.hex(), e, flush=True)
    else:
        raise ValueError("corrupt branch accepted")


def rust():
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(), flush=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        cmd = ["cargo", "+1.95.0", "test", "--offline", "--locked", "-j2",
               "--target-dir", tmp + "/build"]
        for args in [[], ["--release"]]:
            log = subprocess.check_output(cmd + args + ["--", "--test-threads=1"], cwd=CRATE, text=True,
                                          stderr=subprocess.STDOUT)
            need("test owned_capacity_and_rejection ... ok" in log, log)
            print(args or ["debug"], *[s for s in log.splitlines()
                                      if s.startswith("test ") and s.endswith(" ... ok")], sep="\n", flush=True)
        mutant = Path(tmp) / "mutant"
        for rel in ["Cargo.toml", "Cargo.lock", "src/lib.rs", "src/probe.rs",
                    "src/thread_name.rs", "tests/thread_name.rs"]:
            (mutant / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(CRATE / rel, mutant / rel)
        src = mutant / "src/thread_name.rs"
        src.write_text(src.read_text().replace("try_reserve_exact(1)", "try_reserve(1)"))
        p = subprocess.run(cmd[:-1] + [tmp + "/wrong", "--release", "--test", "thread_name"],
                           cwd=mutant, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        need(p.returncode == 101 and "len=0 spare=0" in p.stdout and
             "test result: FAILED" in p.stdout, p.stdout)
        print("rejected amortized growth at len=0 spare=0", flush=True)
        print(*[s for s in p.stdout.splitlines() if "Trace {" in s], sep="\n", flush=True)


if __name__ == "__main__":
    with (ROOT / "artifacts/node/115/hl-node").open("rb") as f:
        inspect(f)
    rust()
