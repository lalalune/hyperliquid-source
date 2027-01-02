"""Static #115 caller proof. Run from repository root with Python 3."""
import hashlib
import io
import struct
import subprocess
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

ROOT = Path("src/node115-fee-window-scan")
WORK = Path("work/fees03")
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HELPER = 0x36e1b10
FAIL = 0x36a2ad6
LOOPS = [0x36a2690, 0x36a26d0, 0x36a2710, 0x36a2750, 0x36a2780, 0x36a27b0]
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def decode(data, start):
    rows = list(MD.disasm(data, start))
    require(sum(i.size for i in rows) == len(data), "decode gap")
    require(len({i.address for i in rows}) == len(rows), "duplicate instruction address")
    return {i.address: i for i in rows}


def field(i):
    return i.mnemonic + " " + i.op_str


def edge(rows, addr, op, dest):
    i = rows[addr]
    require(i.mnemonic == op and i.operands[0].imm == dest, hex(addr))


def target():
    with NODE.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
        require(digest == SHA, "node digest")
        print("node", digest)
        elf = ELFFile(f)

        def read(name, va, n):
            s = elf.get_section_by_name(name)
            pos = va - s["sh_addr"]
            require(0 <= pos <= s["sh_size"] - n, name)
            f.seek(s["sh_offset"] + pos)
            return f.read(n)

        def body(fde, start, end):
            delta, size = struct.unpack("<iI", read(".eh_frame", fde + 8, 8))
            require((fde + 8 + delta, size) == (start, end - start), "FDE")
            code = read(".text", start, size)
            rows = decode(code, start)
            print("FDE", hex(fde), hex(start), hex(end), size, len(rows), hashlib.sha256(code).hexdigest())
            return rows, code

        caller, code = body(0x11ef280, 0x36a1c20, 0x36a31ff)
        _, helper = body(0xe054f0, HELPER, HELPER + 113)
        return caller, code, helper


def guards(rows):
    for n, a in enumerate(LOOPS):
        edge(rows, a + 4, "jbe" if n in (1, 2, 3) else "jb", a + 29)
        edge(rows, a + 22, "jbe", a)
        edge(rows, a + 24, "jmp", FAIL)
        require(field(rows[a + 13]) == "ucomisd xmm0, qword ptr [rax - 8]", "direction")
    for a, op, dest in [
        (0x36a27df, "jbe", 0x36a27f6), (0x36a27ef, "jb", 0x36a27db),
        (0x36a27f1, "jmp", FAIL), (0x36a27fe, "jb", 0x36a2817),
        (0x36a2810, "jb", 0x36a27fa), (0x36a2812, "jmp", FAIL),
        (0x36a283a, "call", HELPER), (0x36a2841, "jne", FAIL),
        (0x36a2865, "je", 0x36a2a0d), (0x36a2873, "jbe", FAIL),
        (0x36a2892, "ja", 0x36a2862), (0x36a2894, "jmp", FAIL),
    ]:
        edge(rows, a, op, dest)
    require(rows[0x36a2826].operands[1].imm == 2, "width")
    for a in (FAIL, 0x36a2a0d):
        require(a in rows, "exit outside caller")
    for a, i in rows.items():
        if 0x36a2674 <= a < 0x36a2899:
            print(f"{a:x} {i.bytes.hex()} {field(i)}")


def compile_object(source, output):
    subprocess.run(["rustc", "+1.95.0", "--edition", "2021", "-O", "--crate-type", "lib",
                    "--emit=obj", str(source), "-o", str(output)], check=True)
    return output.read_bytes()


def section(elf, pattern):
    matches = [s for s in elf.iter_sections() if s.name.startswith(".text.") and pattern in s.name]
    require(len(matches) == 1, pattern)
    return matches[0]


def relocs(elf, s):
    rs = elf.get_section_by_name(".rela" + s.name)
    symbols = elf.get_section(rs["sh_link"])
    result = []
    for r in rs.iter_relocations():
        name = symbols.get_symbol(r["r_info_sym"]).name
        if not name:
            name = elf.get_section(symbols.get_symbol(r["r_info_sym"])["st_shndx"]).name
        result.append((r["r_offset"], r["r_info_type"], r["r_addend"], name))
    return result


def compare(obj, code, helper):
    elf = ELFFile(io.BytesIO(obj))
    ordered = section(elf, "7ordered17")
    inc = section(elf, "9increases17")
    call = relocs(elf, ordered)
    refs = relocs(elf, inc)
    require([(a, t, b) for a, t, b, _ in call] ==
            [(0x10a, 4, -4), (0x164, 4, -4), (0x189, 4, -4)], "caller relocations")
    require(call[-1][3] == inc.name and all("try_fold" in r[3] for r in call[:2]), "callee")
    require([(a, t, b) for a, t, b, _ in refs] == [(93, 2, -4), (109, 9, -4)], "helper relocations")
    require("panic_bounds_check" in refs[1][3] and ".data.rel.ro" in refs[0][3], "panic refs")
    for s in [ordered, inc] + [elf.get_section_by_name(r[3]) for r in call[:2]]:
        print(s.name, s.data().hex())
        for r in relocs(elf, s):
            print("RELA offset,type,addend,symbol", *r)
    compiled = ordered.data()
    rows = decode(compiled, 0)
    require(field(rows[0x191]) == "xor eax, eax", "reject")
    total = 0
    for n, a in enumerate(LOOPS[:5]):
        b = 0x10 + 48 * n
        edge(rows, b + 24, "jmp", 0x191)
        old = code[a-0x36a1c20:a-0x36a1c20+29]
        new = compiled[b:b+29]
        require(old[:24] == new[:24], "loop identity")
        diff = [k for k in range(29) if old[k] != new[k]]
        total += len(diff)
        print(hex(a), hex(b), old.hex(), new.hex(), "diff", diff)
    print("five loops raw", 145-total, "/145; through backedges 120/120")
    body = inc.data()
    require(len(body) == len(helper), "helper size")
    diff = [k for k in range(113) if helper[k] != body[k]]
    require(set(diff) <= set(range(93, 97)) | set(range(109, 113)), "helper body")
    print("helper", helper.hex(), "raw", 113-len(diff), "/113 diff", diff)
    return elf.get_section_by_name(".rela" + ordered.name)["sh_offset"]


def main():
    WORK.mkdir(parents=True, exist_ok=True)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
          "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    rows, code, helper = target()
    guards(rows)
    for path in [ROOT/"ordering.rs", ROOT/"tests/ordering.rs", ROOT/"lib.rs"]:
        print(hashlib.sha256(path.read_bytes()).hexdigest(), path)
    obj = compile_object(ROOT/"ordering.rs", WORK/"ordering.o")
    pos = compare(obj, code, helper)
    # Corrupt only the RELA addend of the final call in a private ELF copy.
    damaged = bytearray(obj)
    struct.pack_into("<q", damaged, pos + 2*24 + 16, -3)
    try:
        compare(damaged, code, helper)
    except ValueError as e:
        require(str(e) == "caller relocations", "unrelated failure")
        print("REJECT corrupt call addend -3")
    else:
        raise ValueError("corrupt object accepted")


if __name__ == "__main__":
    main()
