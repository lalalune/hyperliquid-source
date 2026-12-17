"""RE-006 #3915. Grouping field provenance and two MessagePack implementations."""
import hashlib
import io
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VEC, REF = 0x50d8490, 0x50d8800
TABLES = {
    VEC: (0x91a360, [0x50d84ae, 0x50d85c4, 0x50d84f7, 0x50d8550]),
    REF: (0x91a370, [0x50d881c, 0x50d88b1, 0x50d8846, 0x50d8870]),
}


def require(ok, label):
    if not ok:
        raise ValueError(label)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build():
    with tempfile.TemporaryDirectory() as target:
        subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
                        "--lib", "--target-dir", target, "--", "-Csave-temps",
                        "-Crelocation-model=pie"], cwd=HERE, check=True)
        result = {}
        for path in Path(target, "release/deps").glob("group-*.group*.rcgu.o"):
            elf = ELFFile(io.BytesIO(path.read_bytes()))
            for name in ("encode", "borrowed"):
                sec = elf.get_section_by_name(".text." + name)
                if sec:
                    require(name not in result, "duplicate candidate")
                    result[name] = sec.data()
        require(set(result) == {"encode", "borrowed"}, "missing candidates")
        return result


def inspect(text, ro, fdes):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    code = {}
    calls = []

    def op(base, site, mnemonic):
        if base not in code:
            require(base in fdes, hex(base))
            insns = list(md.disasm(text[base:fdes[base]], base))
            require(insns and insns[-1].address + insns[-1].size == fdes[base], "decode")
            code[base] = {i.address: i for i in insns}
        i = code[base].get(site)
        require(i and i.mnemonic == mnemonic, hex(site))
        return i

    def imm(base, site, value, mnemonic="mov"):
        i = op(base, site, mnemonic)
        require(i.operands[-1].type == capstone.CS_OP_IMM and
                i.operands[-1].imm == value, hex(site))

    def call(base, site, dest):
        require(dest in fdes, hex(dest))
        imm(base, site, dest, "call")
        calls.append([hex(site), hex(dest)])

    def addr(base, site, dest):
        i = op(base, site, "lea")
        m = i.operands[1].mem
        require(m.base == capstone.x86.X86_REG_RIP and
                site + i.size + m.disp == dest, hex(site))

    def literal(base, site, dest, value):
        addr(base, site, dest)
        require(ro[dest:dest+len(value)] == value, hex(dest))

    for caller, field, site, dest in [(0x59343e0, 0x59344a2, 0x59344f5, VEC),
                                       (0x5934090, 0x593414f, 0x5934159, REF)]:
        require(op(caller, field, "lea").op_str == "rsi, [r14 + 0x50]", "field")
        call(caller, site, dest)
    imm(0x59343e0, 0x59344d9, int.from_bytes(b"grouping", "little"), "movabs")
    literal(0x5934090, 0x5934135, 0x459190, b"grouping")
    imm(0x5934090, 0x593413c, 8)
    for base, (table, arms) in TABLES.items():
        addr(base, base + (14 if base == VEC else 12), table)
        offsets = struct.unpack_from("<4i", ro, table)
        require([table + x for x in offsets] == arms and
                all(x in code[base] for x in arms), "variant table")

    # The direct writer stores string bytes as little-endian immediates.
    for marker, start, end, word in [
        (0x50d84c2, 0x50d84e4, None, b"na"),
        (0x50d85d8, 0x50d85fa, 0x50d8608, b"normalTpsl"),
        (0x50d850b, 0x50d852d, 0x50d853b, b"positionTpsl"),
    ]:
        imm(VEC, marker, 0xa0 + len(word))
        imm(VEC, start, int.from_bytes(word[:8], "little"), "movabs" if end else "mov")
        if end:
            imm(VEC, end, int.from_bytes(word[8:], "little"))
    for site, value in [(0x50d8567, 0x81), (0x50d857e, 0xa1), (0x50d859c, 0x70)]:
        imm(VEC, site, value)
    require(op(VEC, 0x50d8550, "mov").op_str == "ebx, dword ptr [rsi + 4]", "rate")
    require(op(VEC, 0x50d85ad, "mov").op_str == "rdx, rbx", "zero extended rate")
    require(op(REF, 0x50d8870, "mov").op_str == "ecx, dword ptr [rsi + 4]", "rate")
    require(op(0x53021f0, 0x530224d, "mov").op_str == "edx, dword ptr [rax]", "u32")
    call(VEC, 0x50d85b0, 0x57cfd20)
    for site, dest, word in [(0x50d8826, 0x91b3df, b"na"), (0x50d88bb, 0x91b3e1, b"normalTpsl"),
                             (0x50d8850, 0x91b3eb, b"positionTpsl")]:
        literal(REF, site, dest, word)
        imm(REF, site+7, len(word))
        call(REF, site+15, 0x57cf860)
    literal(REF, 0x50d8883, 0x91c238, b"GroupingSerde")
    literal(REF, 0x50d888a, 0x91b3f7, b"p")
    imm(REF, 0x50d8891, 13)
    imm(REF, 0x50d889c, 3)
    imm(REF, 0x50d88a4, 1, "push")
    call(REF, 0x50d88a6, 0x53021f0)
    imm(0x53021f0, 0x530222f, 0x81)
    call(0x53021f0, 0x530223d, 0x57cf860)
    call(0x53021f0, 0x5302255, 0x57d00b0)
    for base, a, b, c in [(0x57cfd20, 0x57cfd28, 0x57cfd31, 0x57cfd5f),
                          (0x57d00b0, 0x57d00be, 0x57d00c7, 0x57d0109)]:
        imm(base, a, 256, "cmp")
        require(op(base, b, "test").op_str == "dl, dl", "positive fixint")
        op(base, b+2, "js")
        imm(base, c, 65536, "cmp")
    for marker, direct, site, helper in [(0xcc, 0x57cfe24, 0x57d0165, 0x57d0250),
                                         (0xcd, 0x57cfd7c, 0x57d0117, 0x57d0510),
                                         (0xce, 0x57cfdd8, 0x57d0141, 0x57d0750)]:
        imm(0x57cfd20, direct, marker)
        call(0x57d00b0, site, helper)
        imm(helper, helper+0x2a, marker)
    imm(0x57cfd20, 0x57cfd88, 8, "rol")
    imm(0x57d0510, 0x57d05c4, 8, "rol")
    op(0x57cfd20, 0x57cfde4, "bswap")
    op(0x57d0750, 0x57d0804, "bswap")
    return calls


def main():
    node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(node) == SHA, "digest")
    print(SHA, sys.version.split()[0], capstone.__version__, elftools.__version__)
    elf = ELFFile(io.BytesIO(node))

    def section(name):
        s = elf.get_section_by_name(name)
        return bytearray(s["sh_addr"]) + s.data()

    text, ro = section(".text"), section(".rodata")
    fdes = {f["start"]: f["end"] for f in fde_extents.eh_frame_records(node)[1]}
    calls = inspect(text, ro, fdes)
    print("verified call edges", calls)
    for buf, pos in [(text, int(site, 16)+1) for site, _ in calls] + [
        (ro, 0x91a360), (ro, 0x91a370), (ro, 0x91b3eb), (text, 0x50d84e8),
        (text, 0x593414f+3), (text, 0x57d027a+3)]:
        buf[pos] ^= 1
        try:
            inspect(text, ro, fdes)
        except ValueError:
            pass
        else:
            raise ValueError("missed corruption " + hex(pos))
        finally:
            buf[pos] ^= 1
    print(len(calls)+6, "corruptions rejected")
    rust = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    require("release: 1.95.0\n" in rust and "host: x86_64-unknown-linux-gnu" in rust, "toolchain")
    print(rust.strip())
    bodies = build()
    require(bodies == build(), "unstable build")
    for base, name in [(VEC, "encode"), (REF, "borrowed")]:
        actual = text[base:fdes[base]]
        candidate = bodies[name]
        require(len(actual) != len(candidate), "revisit comparison")
        print(name, hex(base), hex(fdes[base]), "target", len(actual), digest(actual),
              "compiler", len(candidate), digest(candidate), "length mismatch, no credit")


if __name__ == "__main__":
    main()
