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

EXPECTED_OFFLINE_LOG_EXACT = ['RE-001 #3906 node115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone 5.0.7', 'FDE ca73b0 141e960..141eada 106 instructions 18 branches 9fc8e9eb78fd3e81b493bf16e3acf8e62a2af18c6d5af2c9242973d1ef0893d0', 'FDE 13cd710 5ca5760..5ca58c3 98 instructions 17 branches dbb953f930491a31d1471558dac0105e2a94fb3484fe281ae620a0d5086213ef', 'FDE 103de60 141e170..141e251 73 instructions 10 branches 39df9f9890cd1c01b98ca932d10a14404f1818d5fe040c8c8d05cf928a328a44', 'FDE ca71c4 141e0e0..141e162 43 instructions 8 branches 60fdcd463a8bf08751d885ddb6c150caeb569ba71178058a6f51e5e6df55fa8f', '141ea80 ff150a0c0c05 call 64df690 => 141e170', '5ca584e ff153c9e8300 call 64df690 => 141e170', '5ca589b ff15ff9d8300 call 64df6a0 => 1680c30', '141e1f0 e8ebfeffff call 141e0e0 => 141e0e0', '141e106 ff157c140c05 call 64df588 => 635a7a0', '141e125 ff1555130c05 call 64df480 => 6355830', '141e1a9 ff15d9130c05 call 64df588 => 635a7a0', '0x94a1ad thread name may not contain interior null bytes', '5ca5769 488b0f mov rcx, qword ptr [rdi]', '5ca576c 488b4708 mov rax, qword ptr [rdi + 8]', '5ca5770 488b5710 mov rdx, qword ptr [rdi + 0x10]', '5ca5774 4883fa0f cmp rdx, 0xf', '5ca5778 772d ja 0x5ca57a7', '5ca5790 803c3800 cmp byte ptr [rax + rdi], 0', '5ca5794 0f84c4000000 je 0x5ca585e', '5ca583e 48894dd8 mov qword ptr [rbp - 0x28], rcx', '5ca5842 488945e0 mov qword ptr [rbp - 0x20], rax', '5ca5846 488955e8 mov qword ptr [rbp - 0x18], rdx', '5ca584a 488d7dd8 lea rdi, [rbp - 0x28]', '5ca585b 4889f7 mov rdi, rsi', '5ca585e 4889ce mov rsi, rcx', '5ca5861 48f7de neg rsi', '5ca5864 7107 jno 0x5ca586d', '5ca5866 4883c428 add rsp, 0x28', '5ca586a 5b pop rbx', '5ca586b 5d pop rbp', '5ca586c c3 ret', '5ca586d 48894dd8 mov qword ptr [rbp - 0x28], rcx', '5ca5871 488945e0 mov qword ptr [rbp - 0x20], rax', '5ca5875 488955e8 mov qword ptr [rbp - 0x18], rdx', '5ca5879 48897df0 mov qword ptr [rbp - 0x10], rdi', '141e17f 4c8b37 mov r14, qword ptr [rdi]', '141e182 488b5f10 mov rbx, qword ptr [rdi + 0x10]', '141e186 4939de cmp r14, rbx', '141e189 7450 je 0x141e1db', '141e18b 488b4708 mov rax, qword ptr [rdi + 8]', '141e18f c6041800 mov byte ptr [rax + rbx], 0', '141e193 48ffc3 inc rbx', '141e196 4939de cmp r14, rbx', '141e199 7619 jbe 0x141e1b4', '141e1db 488d4b01 lea rcx, [rbx + 1]', '141e1df 4c8b7708 mov r14, qword ptr [rdi + 8]', '141e1e3 488d7dc8 lea rdi, [rbp - 0x38]', '141e1e7 4889de mov rsi, rbx', '141e1ea 4c89f2 mov rdx, r14', '141e1ed 4989cf mov r15, rcx', '141e1f0 e8ebfeffff call 0x141e0e0', '141e1f5 837dc801 cmp dword ptr [rbp - 0x38], 1', '141e1f9 741d je 0x141e218', '141e1fb 488b45d0 mov rax, qword ptr [rbp - 0x30]', '141e1ff c6041800 mov byte ptr [rax + rbx], 0', '141e203 4c89fa mov rdx, r15', '141e0fb 4885f6 test rsi, rsi', '141e0fe 741d je 0x141e11d', '141e100 4889d7 mov rdi, rdx', '141e103 4c89f6 mov rsi, r14', 'rejected 7219 wrong shrink split', 'rustc 1.95.0 (59807616e 2026-04-14)', "['debug']", 'test first_zero_survives_scan_boundaries_with_unmodified_tail ... ok', 'test appends_nul_for_empty_and_clean_slices ... ok', 'test rejects_first_interior_nul_returning_exact_unmodified_bytes ... ok', 'test owned_capacity_and_rejection ... ok', "['--release']", 'test first_zero_survives_scan_boundaries_with_unmodified_tail ... ok', 'test appends_nul_for_empty_and_clean_slices ... ok', 'test rejects_first_interior_nul_returning_exact_unmodified_bytes ... ok', 'test owned_capacity_and_rejection ... ok', 'rejected amortized growth at len=0 spare=0', '  left: Trace { calls: 2, old: 8, new: 1, refuse: false }', ' right: Trace { calls: 1, old: 0, new: 1, refuse: false }']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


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
    print("RE-001 #3906 node115", SHA, "capstone", cs.__version__)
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
              "instructions", len(edges), "branches", sha256(raw).hexdigest())
        ins.update(body)

    for site, dest in [(0x141ea80, 0x64df690), (0x5ca584e, 0x64df690),
                       (0x5ca589b, 0x64df6a0), (0x141e1f0, 0x141e0e0),
                       (0x141e106, 0x64df588), (0x141e125, 0x64df480),
                       (0x141e1a9, 0x64df588)]:
        i = ins[site]
        need(i.mnemonic == "call" and destination(i) == dest, "call edge")
        print(f"{site:x} {i.bytes.hex()} call {dest:x} => {found.get(dest,dest):x}")
    msg = ins[0x5ca587d]
    addr = msg.address + msg.size + msg.operands[1].mem.disp
    literal = read(addr, ins[0x5ca5896].operands[1].imm)
    need(literal == b"thread name may not contain interior null bytes", "literal")
    print(hex(addr), literal.decode())
    for a, b in [(0x5ca5769, 0x5ca577a), (0x5ca5790, 0x5ca579a),
                 (0x5ca583e, 0x5ca584e), (0x5ca585b, 0x5ca587d),
                 (0x141e17f, 0x141e19b), (0x141e1db, 0x141e206),
                 (0x141e0fb, 0x141e106)]:
        for pc, i in ins.items():
            if a <= pc < b:
                print(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    check_split(ins)
    pc = 0x141e199
    corrupt = bytearray(ins[pc].bytes)
    corrupt[0] ^= 4  # jbe -> jb, losing the exact fit
    try:
        check_split({pc: next(md.disasm(corrupt, pc))})
    except ValueError as e:
        need(str(e) == "wrong shrink split", "unexpected error")
        print("rejected", corrupt.hex(), e)
    else:
        raise ValueError("corrupt branch accepted")


def rust():
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        cmd = ["cargo", "+1.95.0", "test", "--offline", "--locked", "-j2",
               "--target-dir", tmp + "/build"]
        for args in [[], ["--release"]]:
            log = subprocess.check_output(cmd + args + ["--", "--test-threads=1"], cwd=CRATE, text=True,
                                          stderr=subprocess.STDOUT)
            need("test owned_capacity_and_rejection ... ok" in log, log)
            print(args or ["debug"], *[s for s in log.splitlines()
                                      if s.startswith("test ") and s.endswith(" ... ok")], sep="\n")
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
        print("rejected amortized growth at len=0 spare=0")
        print(*[s for s in p.stdout.splitlines() if "Trace {" in s], sep="\n")


if __name__ == "__main__":
    with (ROOT / "artifacts/node/115/hl-node").open("rb") as f:
        inspect(f)
    rust()
