"""Static #115 system approval edges and differential Rust projection. Run at repo root."""
import hashlib
import itertools
from pathlib import Path
import subprocess
import sys
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records

PACKET = Path(__file__).resolve().parent
TARGET = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BOUNDS = {0x54a3a00: 0x54a4468, 0x5520ca0: 0x55214d0,
          0x55f43a0: 0x55f457f, 0x3c1a510: 0x3c1ae41}
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def require(ok, message):
    if not ok:
        raise ValueError(message)


def decode(data, delta):
    code = {}
    for start, end in BOUNDS.items():
        pc = start
        for ins in MD.disasm(data[start-delta:end-delta], start):
            code[pc] = ins
            pc += ins.size
        require(pc == end, hex(pc))
    return code


def check(code):
    def at(addr, op):
        i = code[addr]
        require(i.mnemonic + " " + i.op_str == op, hex(addr))

    at(0x54a3b07, "add r15, 8")
    at(0x54a3b17, "call 0x5520ca0")
    at(0x5520ce1, "mov qword ptr [rsp + 0xe0], rcx")
    at(0x55212a7, "mov rcx, qword ptr [rsp + 0xe0]")
    at(0x55212af, "mov r8, qword ptr [rcx]")
    at(0x55212b2, "mov eax, dword ptr [rcx + 0x18]")
    at(0x55212b9, "movdqu xmm0, xmmword ptr [rcx + 8]")
    at(0x55212c4, "movabs rax, 0xccccccccccccccc")
    at(0x55212ce, "cmp r8, rax")
    at(0x55212d1, "jae 0x5521419")
    at(0x552141e, "mov word ptr [rcx + 0x10], 0x154")
    at(0x5521424, "mov qword ptr [rcx + 0x18], r8")
    at(0x5521428, "jmp 0x5521486")
    at(0x5521486, "mov al, 0xf")
    at(0x5521488, "mov byte ptr [rcx], al")
    at(0x55212ec, "call 0x55f43a0")
    at(0x55212f8, "jne 0x552142a")
    at(0x55212fe, "mov al, 0xe")
    at(0x55f43b7, "test r8, r8")
    at(0x55f43ba, "je 0x55f4471")
    at(0x55f43c0, "cmp qword ptr [rsi + 0x7d0], 0")
    at(0x55f43c8, "je 0x55f4536")
    require(code[0x55f4562].mnemonic == "ud2", "missing trap")
    at(0x55f4412, "call 0x4716be0")
    at(0x55f4456, "cmp qword ptr [rsp + 0x20], 0x5f5e0ff")
    at(0x55f4468, "jg 0x55f4471")
    at(0x55f446a, "mov word ptr [rbx], 0x138")
    at(0x55f4486, "cmp word ptr [rsp + 0x20], 0x1a2")
    at(0x3c1a5e5, "call 0x4717c50")
    at(0x3c1a5fa, "je 0x3c1a690")
    at(0x3c1a607, "mov cx, 0x13c")
    at(0x3c1a60b, "cmp rax, 0xa")
    at(0x3c1a60f, "ja 0x3c1ad86")


def inspect():
    data = TARGET.read_bytes()
    require(hashlib.sha256(data).hexdigest() == SHA, "target digest")
    print("RE-010 Linux x86-64 #115", SHA, "capstone", cs.__version__, sys.version.split()[0])
    _, fdes = eh_frame_records(data)
    selected = [f for f in fdes if f["start"] in BOUNDS]
    require(len(selected) == 4 and {f["start"]: f["end"] for f in selected} == BOUNDS, "FDEs")
    for f in selected:
        print("FDE %x %x..%x" % (f["fde"], f["start"], f["end"]))
    with TARGET.open("rb") as stream:
        elf = ELFFile(stream)
        text = elf.get_section_by_name(".text")
        delta = text["sh_addr"] - text["sh_offset"]
        code = decode(data, delta)
        check(code)
        for addr, offset, target in [(0x55f4450, 0x14adb0, 0x3beb980),
                                     (0x55f4480, 0x14e1e8, 0x3c1a510)]:
            ins = code[addr]
            slot = ins.address + ins.size + ins.disp
            rela = elf.get_section_by_name(".rela.dyn")
            idx, rem = divmod(offset - rela["sh_offset"], rela["sh_entsize"])
            r = rela.get_relocation(idx)
            require(ins.mnemonic == "call" and ins.op_str.startswith("qword ptr [rip")
                    and not rem and (r["r_offset"], r["r_info"], r["r_addend"]) ==
                    (slot, 8, target), "relative call")
            print("call %x via %x RELATIVE -> %x" % (addr, slot, target))
    for lo, hi in [(0x54a3b07, 0x54a3b1c), (0x5520cbb, 0x5520ce9),
                   (0x5521280, 0x552130a), (0x5521419, 0x552148a),
                   (0x55f43b1, 0x55f4417), (0x55f443e, 0x55f4496),
                   (0x55f4536, 0x55f4564), (0x3c1a5e5, 0x3c1a615)]:
        while lo < hi:
            i = code[lo]
            print(f"{lo:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
            lo += i.size
        require(lo == hi, "window end")
    for addr, pos, xor in [(0x55212d1, 1, 4), (0x5521424, 3, 8), (0x55f4468, 0, 8)]:
        raw = bytearray(code[addr].bytes)
        raw[pos] ^= xor
        bad = next(MD.disasm(bytes(raw), addr))
        try:
            check({**code, addr: bad})
        except ValueError as e:
            require(str(e) == hex(addr), "wrong failure")
            print("rejected", hex(addr), raw.hex(), bad.mnemonic, bad.op_str)
        else:
            raise ValueError("mutation survived")
    return code


def compare(code):
    def imm(addr):
        return code[addr].operands[-1].imm

    limit, floor, cap = map(imm, [0x55212c4, 0x55f4456, 0x3c1a60b])
    cases = []
    expected = []
    for fee, amount, (count, existing) in itertools.product(
            [0, 1, limit-1, limit, limit+1, 1 << 63, (1 << 64)-1],
            [-(1 << 63), -1, floor, floor+1, (1 << 63)-1],
            [(0, 0), (cap, 0), (cap, 1), (cap+1, 0), (cap+1, 1)]):
        cases.append(f"{fee} {amount} {count} {existing}")
        state = {i: 73 for i in range(1-existing, count+1-existing)}
        rejected, called, present = "-", 0, bool(count)
        if fee >= limit:
            status, rejected = imm(0x552141e), str(fee)
        elif fee == 0:
            status, present = imm(0x55f4486), True
            state.pop(0, None)
        else:
            called = 1
            if amount <= floor:
                status = imm(0x55f446a)
            elif count > cap:
                status = imm(0x3c1a607)
            else:
                status, present = imm(0x55f4486), True
                state[0] = fee
        row = "present" if present else "absent"
        row += "".join(f" {k}={state[k]}" for k in sorted(state))
        expected.append(f"{status:x} {rejected} {called} {row}")
    rust = ["rustc", "+1.95.0"]
    print(subprocess.check_output(rust + ["-V"], text=True).strip())
    with tempfile.TemporaryDirectory(dir="work") as temp:
        lib = Path(temp) / "libnode115_builder_approval.rlib"
        exe = Path(temp) / "probe"
        flags = rust + ["--edition=2021", "-O"]
        subprocess.run(flags + ["--crate-type=rlib", "--crate-name=node115_builder_approval",
                       "src/node115-builder-approval/lib.rs", "-o", lib], check=True)
        subprocess.run(flags + [PACKET / "probe.rs", "--extern",
                       f"node115_builder_approval={lib}", "-o", exe], check=True)
        actual = subprocess.check_output([exe], input="\n".join(cases), text=True).splitlines()
    require(len(actual) == len(cases), "case count")
    for case, want, got in zip(cases, expected, actual):
        require(want == got, (case, want, got))
    for i in [0, 50, 60, 65, 66, 69, 79, 90, 174]:
        print(cases[i], "=>", actual[i])
    print(len(actual), "Rust rows agree with static projection; sha256",
          hashlib.sha256("\n".join(actual).encode()).hexdigest())


if __name__ == "__main__":
    compare(inspect())
