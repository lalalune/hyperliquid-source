"""RE-011 #3922. Static #115 reload decisions against the Cargo-built Rust API."""
import hashlib
import itertools
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = 0x16E5BA0
SELECT = 0x175D250
EXTENTS = {START: 640, SELECT: 674, 0x150B310: 1951, 0x1740070: 857,
           0x154CE40: 416, 0x15027D0: 273}
BUILD = ROOT / "work/09target"
CRATE = "src/node115-evm-rpc-expensive-call-limiter"
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def decode(code, start):
    ins = {i.address: i for i in MD.disasm(bytes(code), start)}
    assert sum(i.size for i in ins.values()) == len(code)
    for i in ins.values():
        if i.mnemonic.startswith("j"):
            assert i.operands[0].imm in ins, hex(i.address)
    return ins


def check(ins, addr, expected):
    i = ins[addr]
    actual = f"{i.mnemonic} {i.op_str}".strip()
    assert actual == expected, (hex(addr), actual, expected)
    print(f"{addr:x} {i.bytes.hex()} {actual}")


def target():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert hashlib.sha256(data).hexdigest() == SHA
    print("RE-011 #3922 node #115", SHA, "capstone", cs.__version__)
    secs = sections(data)
    _, fdes = eh_frame_records(data, secs)
    assert sorted((f["start"], f["end"] - f["start"]) for f in fdes
                  if f["start"] in EXTENTS) == sorted(EXTENTS.items())
    for start, size in EXTENTS.items():
        print(f"FDE {start:#x}..{start+size:#x} {size}")
    sec = {s["name"]: s for s in secs}

    def read(name, addr, size):
        s = sec[name]
        offset = addr - s["address"]
        assert 0 <= offset <= s["size"] - size
        pos = s["offset"] + offset
        return data[pos:pos+size]

    code = read(".text", START, EXTENTS[START])
    ins = decode(code, START)
    caller = decode(read(".text", SELECT, EXTENTS[SELECT]), SELECT)
    check(caller, 0x175D26A, "call 0x16e5ba0")
    check(caller, 0x175D26F, "test al, al")
    check(caller, 0x175D271, "je 0x175d3de")
    links = {0x16E5BC6: 0x1629690, 0x16E5BD2: 0x154CE40,
             0x16E5BF3: 0x15027D0, 0x16E5D06: 0x150B310,
             0x175D2F6: 0x150B310, 0x175D479: 0x150B310}
    rel = sec[".rela.dyn"]
    slots = {a: dest for a, typ, dest in struct.iter_unpack(
        "<QQq", read(".rela.dyn", rel["address"], rel["size"]))
        if typ == 8 and dest in links.values()}
    for addr, dest in links.items():
        i = (caller if addr >= SELECT else ins)[addr]
        assert i.mnemonic == "call" and i.operands[0].mem.base == cs.x86.X86_REG_RIP
        slot = addr + i.size + i.disp
        assert slots[slot] == dest
        print(f"{addr:x} call [{slot:#x}] RELATIVE -> {dest:#x}")
    literal = b"Error updating FileModTimeTracker for "
    assert read(".rodata", 0x432626, len(literal)) == literal
    assert 0x16E5CCD + ins[0x16E5CC6].disp == 0x432625
    for addr, op in {
        0x16E5BB7: "lea r15, [rdi + 0x38]",
        0x16E5BD8: "test al, al", 0x16E5BDA: "je 0x16e5d23",
        0x16E5BF9: "mov ebp, dword ptr [rsp + 0x10]",
        0x16E5BFD: "cmp ebp, 1", 0x16E5C00: "jne 0x16e5c15",
        0x16E5C02: "xor bpl, 1", 0x16E5C10: "jmp 0x16e5d25",
        0x16E5C15: "mov r13d, dword ptr [rsp + 0x14]",
        0x16E5C1A: "mov eax, dword ptr [rsp + 0x18]",
        0x16E5C1E: "mov dword ptr [rsp + 0xc], eax",
        0x16E5C22: "mov eax, dword ptr [rsp + 0x1c]",
        0x16E5C26: "mov dword ptr [rsp + 8], eax",
        0x16E5C2A: "cmp r13d, dword ptr [rbx + 0x58]",
        0x16E5C2E: "setg al", 0x16E5C31: "jne 0x16e5c4e",
        0x16E5C33: "mov eax, dword ptr [rsp + 0xc]",
        0x16E5C37: "cmp eax, dword ptr [rbx + 0x5c]",
        0x16E5C3A: "seta al", 0x16E5C3D: "jne 0x16e5c4e",
        0x16E5C3F: "mov eax, dword ptr [rsp + 8]",
        0x16E5C43: "cmp eax, dword ptr [rbx + 0x60]",
        0x16E5C46: "jbe 0x16e5d23", 0x16E5C4C: "jmp 0x16e5c56",
        0x16E5C4E: "test al, al", 0x16E5C50: "je 0x16e5d23",
        0x16E5C67: "call 0x1740070",
        0x16E5C6C: "cmp byte ptr [rsp + 0x80], 0", 0x16E5C74: "je 0x16e5d39",
        0x16E5D1F: "mov qword ptr [rbx + 0x50], r15",
        0x16E5D23: "xor ebp, ebp", 0x16E5D25: "mov eax, ebp", 0x16E5D38: "ret",
        0x16E5D49: "movups xmmword ptr [rbx + 0x28], xmm1",
        0x16E5D4D: "movups xmmword ptr [rbx + 0x18], xmm0",
        0x16E5D51: "mov dword ptr [rbx + 0x58], r13d",
        0x16E5D59: "mov dword ptr [rbx + 0x5c], eax",
        0x16E5D60: "mov dword ptr [rbx + 0x60], eax",
        0x16E5D71: "mov qword ptr [rbx + 0x50], 0",
        0x16E5D8E: "mov bpl, 1", 0x16E5D91: "jmp 0x16e5d25",
    }.items():
        check(ins, addr, op)
    return code, ins


def decision(ins, pair):
    """Evaluate just the decoded comparison CFG, stopping before load or false."""
    pc = 0x16E5C2A
    while pc not in (0x16E5C56, 0x16E5D23):
        i = ins[pc]
        pc += i.size
        op = i.mnemonic
        if op == "cmp":
            k = (i.disp - 0x58) // 4
            a, b = pair[k+3], pair[k]
            equal = a == b
        elif op == "setg":
            al = (a ^ 0x80000000) > (b ^ 0x80000000)
        elif op == "seta":
            al = a > b
        elif op == "test":
            equal = not al
        elif op.startswith("j"):
            if {"jne": not equal, "je": equal, "jbe": a <= b, "jmp": True}[op]:
                pc = i.operands[0].imm
        else:
            assert op == "mov"
    return int(pc == 0x16E5C56)


def main():
    code, ins = target()
    opts = ["--locked", "--offline", "-j2", "--manifest-path", CRATE + "/Cargo.toml",
            "--target-dir", "work/09target"]
    for action in ["test", "build"]:
        subprocess.run(["cargo", "+1.95.0", action, *opts], cwd=ROOT, check=True)
    lib = BUILD / "debug/libnode115_evm_rpc_expensive_call_limiter.rlib"
    probe = BUILD / "probe09"
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", str(HERE / "probe.rs"),
                    "--extern", f"limiter={lib}", "-L", f"dependency={BUILD}/debug/deps",
                    "-o", str(probe)], check=True)
    pairs = list(itertools.product([0, 0x7fffffff, 0x80000000, 0xffffffff], repeat=6))
    rows = "".join(" ".join(map(str, p)) + "\n" for p in pairs)
    actual = list(map(int, subprocess.check_output([probe], input=rows, text=True).split()))
    assert actual == [decision(ins, p) for p in pairs]
    print("Rust / decoded CFG", len(actual), "pairs", sum(actual), "loads, 0 differences")
    corrupt = bytearray(code)
    at = 0x16E5C2E - START + 1
    assert corrupt[at] == 0x9f
    corrupt[at] = 0x97  # SETG -> SETA, same register and length
    bad = decode(corrupt, START)
    mismatches = sum(decision(bad, p) != v for p, v in zip(pairs, actual))
    assert mismatches == 2048
    print("Rejected setg -> seta mutation at 0x16e5c2e:", mismatches, "differences")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("run with assertions enabled")
    main()
