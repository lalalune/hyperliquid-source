"""Static #115 queue growth replay. Run from repository root with python3 -B."""
from pathlib import Path
import subprocess
import sys
import tempfile

import capstone
sys.path.insert(0, "tools")
import x86_115 as x

HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PUSH, GROW, FINISH, ERROR = 0x24b96e0, 0x43bbc60, 0x43bd550, 0x141e264
ALLOC, REALLOC, LIMIT, NULL = 0x6355830, 0x635a7a0, 0x141e280, 0x141e251
SLOTS = {0x64e5c18: GROW, 0x64df498: ERROR, 0x64df480: ALLOC,
         0x64df588: REALLOC, 0x64df6b0: LIMIT, 0x64df490: NULL}
OWNER = x.HEAP_BASE
OLD, NEW = OWNER + 128, OWNER + 512


def check(ok, detail):
    if not ok:
        raise ValueError(detail)


def inspect(image):
    print("node115", SHA, "capstone", capstone.__version__, "python", sys.version.split()[0])
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for addr, end in [(0x2d30eb0, 0x2d3152e), (PUSH, 0x24b989e),
                      (GROW, 0x43bbcc4), (FINISH, 0x43bd639), (ERROR, 0x141e279)]:
        check(image.exact_fde(addr) == (addr, end), hex(addr))
        off = image.offset(addr)
        code = list(md.disasm(image.blob[off:off+end-addr], addr))
        check(sum(i.size for i in code) == end-addr, "decode")
        starts = {i.address for i in code}
        print(f"FDE {addr:x}..{end:x} instructions={len(code)}")
        for i in code:
            if addr != 0x2d30eb0 and i.mnemonic.startswith("j"):
                check(int(i.op_str, 16) in starts, "bad branch")
            if i.address in (0x2d31517, 0x24b96f8, 0x24b96fb, 0x24b9700,
                             0x43bbc86, 0x43bbc8c, 0x43bbc95, 0x43bbcbe,
                             0x43bd564, 0x43bd56a, 0x43bd577, 0x43bd57d,
                             0x43bd5cb, 0x43bd601, 0x43bd60c, 0x141e268,
                             0x141e26b, 0x141e26d, 0x141e273):
                print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
                if i.address == 0x2d31517:
                    check((i.mnemonic, i.op_str) == ("call", hex(PUSH)), "caller")
    for slot, target in SLOTS.items():
        check(image.relative()[slot] == target, hex(slot))
        print(f"RELATIVE {slot:x} -> {target:x}")


class Frontier(Exception):
    pass


def replay(image, cap, success, patches=None):
    check(cap >= 0, "negative capacity")
    m = x.Machine(image, patches)
    m.real = {GROW, FINISH, ERROR}
    mem = m.memory
    mem.statics.update(SLOTS)
    ptr = OLD if cap else 8
    for n, val in enumerate([cap, ptr, cap]):
        mem.write(OWNER + 8*n, 8, val)
    request = []
    result = []

    def allocate(cpu):
        request.extend([0, cpu.regs[x.RDI]])
        cpu.regs[x.RAX] = NEW if success else 0

    def reallocate(cpu):
        request.extend([cpu.regs[x.RDI], cpu.regs[x.RSI]])
        cpu.regs[x.RAX] = NEW if success else 0

    def limit(cpu):
        check(cpu.regs[x.RDI] == 0, "capacity tag")
        result.extend(["capacity", 0, 0])
        raise Frontier

    def null(cpu):
        result.extend(["allocation", cpu.regs[x.RDI], cpu.regs[x.RSI]])
        raise Frontier

    m.slots = {ALLOC: allocate, REALLOC: reallocate, LIMIT: limit, NULL: null}
    # On failure enter before the push's capacity check. Successful growth
    # stops before the caller would require backing storage for the rows.
    try:
        m.run(GROW if success else PUSH, {x.RDI: OWNER, x.RSI: OWNER + 64})
        check(success, "unexpected return")
        result.extend(["ok", 0, 0])
    except Frontier:
        pass
    check(mem.read(OWNER+16, 8) == cap, "length changed")
    return [cap, int(success), *(request or [0, 0]), *result,
            mem.read(OWNER, 8), mem.read(OWNER+8, 8)], m.seen


def main():
    image = x.load_image(expected=SHA)
    inspect(image)
    last = (2**63 - 8) // 80
    caps = [0, 1, 2, 3, 4, 17, last-1, last, last+1, (2**63 - 8) // 40]
    rows, seen = [], set()
    for cap in caps:
        for success in [False, True]:
            row, path = replay(image, cap, success)
            rows.append(row)
            seen.update(path)
    print("cap success_stub old_arg bytes stop align size final_cap final_ptr")
    data = "".join(" ".join(map(str, r)) + "\n" for r in rows)
    print(data, end="")
    for addr in [0x43bd58a, 0x43bd60c, 0x43bbcb4, 0x141e26d, 0x141e273]:
        check(addr in seen, hex(addr))
    # Change the decoded row-size immediate, keeping the original ELF immutable.
    check(image.blob[image.offset(0x43bbc8e)] == 40, "stride")
    mutant, _ = replay(image, last+1, False, {0x43bbc8e: 39})
    check(mutant[4] == "allocation", mutant)
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        rust = ["rustc", "+1.95.0", "--edition=2024", "-O"]
        print(subprocess.check_output(rust[:2]+["-V"], text=True).strip())
        lib = tmp + "/libspot.rlib"
        subprocess.run(rust+["--crate-type=rlib", "--crate-name=spot",
                             "src/node115-spot-scalar-conversions/src/lib.rs", "-o", lib], check=True)
        exe = tmp + "/compare"
        subprocess.run(rust+[HERE/"compare.rs", "--extern", "spot="+lib, "-o", exe], check=True)
        subprocess.run([exe, str(OLD), str(NEW)], input=data, text=True, check=True)
        bad = subprocess.run([exe, str(OLD), str(NEW)], text=True, capture_output=True,
                             input=" ".join(map(str, mutant))+"\n")
        check(bad.returncode != 0 and "growth mismatch" in bad.stderr, bad.stderr)
    print(f"{len(rows)} Rust matches. Rejected stride 40->39 at {last+1}: {mutant}")


if __name__ == "__main__":
    main()
