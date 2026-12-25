"""RE-002 #3929. Static checks and optional native source comparison."""
from hashlib import sha256
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

packet = Path(__file__).resolve().parent
base = Path("src/node115-l1-block-number-precompile")
vendor = base / "vendor"


def rust():
    # Reuse the implementation's offline path patches in an isolated workspace.
    manifest = (base / "Cargo.toml").read_text()
    patches = manifest[manifest.index("[patch.crates-io]"):]
    patches = re.sub(r'path = "([^"]+)"', lambda m:
                     'path = "' + (base / m[1]).resolve().as_posix() + '"', patches)
    with tempfile.TemporaryDirectory(dir="work") as d:
        p = Path(d)
        (p / "Cargo.toml").write_text(f"""[workspace]
[package]
name = "shape"
version = "0.0.0"
edition = "2021"
[[bin]]
name = "shape"
path = "{(packet / 'probe.rs').as_posix()}"
[dependencies]
alloy-primitives = {{version = "=1.7.3", default-features = false}}
alloy-sol-types = {{version = "=1.7.3", default-features = false}}
{patches}""")
        return subprocess.check_output([
            "cargo", "+1.95.0", "run", "--quiet", "--offline", "-j1",
            "--manifest-path", str(p / "Cargo.toml"), "--target-dir", "work/local23-target"])


def static_fields(ins, flags):
    """Byte provenance over selected copy chains. Integers label record offsets."""
    from capstone.x86 import X86_OP_REG, X86_OP_IMM
    cells = {}
    aliases = dict(eax="rax", ecx="rcx", esi="rsi", edi="rdi", dil="rdi",
                   r8b="r8", r8d="r8", cl="rcx")

    def keys(i, op):
        if op.type == X86_OP_REG:
            name = i.reg_name(op.reg)
            return [(aliases.get(name, name), j) for j in range(op.size)]
        m = op.mem
        name = i.reg_name(m.base)
        if name == "rax" and m.index:
            name = "output"
        elif name == "rax":
            name = "rsp"
            return [(name, 0x178 + m.disp + j) for j in range(op.size)]
        assert name in ("rsp", "rbp", "output")
        return [(name, m.disp + j) for j in range(op.size)]

    def chain(lo, hi):
        for a, i in ins.items():
            if not lo <= a < hi:
                continue
            dst = keys(i, i.operands[0])
            if i.mnemonic == "bswap":
                data = [cells[k] for k in reversed(dst)]
            elif i.mnemonic in ("pxor", "xor"):
                assert i.operands[0].reg == i.operands[1].reg
                data = ["z"] * len(dst)
            elif i.mnemonic.startswith("mov"):
                src = i.operands[1]
                if src.type == X86_OP_IMM:
                    assert src.imm == 0
                    data = ["z"] * len(dst)
                else:
                    data = [j if n == "rbp" else cells.get((n, j), "?")
                            for n, j in keys(i, src)]
                    if i.mnemonic == "movzx":
                        data += ["z"] * (len(dst) - len(data))
                if i.mnemonic == "movd":
                    data += ["z"] * 12
            else:
                raise ValueError(hex(a))
            assert len(data) == len(dst)
            cells.update(zip(dst, data))

    chain(0x38e9713, 0x38e9722)
    if flags & 1:
        chain(0x38e972b, 0x38e9749)
    else:
        chain(0x38e976e, 0x38e9786)
    if flags & 2:
        chain(0x38e978f, 0x38e97b4)
    else:
        chain(0x38e9752, 0x38e976c)
    chain(0x38e97be, 0x38e9815)
    chain(0x38e986e, 0x38e98aa)
    chain(0x38e990f, 0x38e9920)
    chain(0x38e9a6b, 0x38e9b81)
    # The verified unpack and shuffles broadcast lane zero. Signed 0 > x
    # gives all ones for negative x, all zeroes otherwise.
    x = cells["xmm1", 0]
    assert all(cells["xmm0", j] == "z" for j in range(16))
    for j in range(16):
        cells["xmm0", j] = "z" if x == "z" else "sign"
    chain(0x38e9b93, 0x38e9ba5)
    chain(0x38e9ebe, 0x38e9ec9)
    result = []
    for lo, hi in [(0x38e9ed5, 0x38e9ef5), (0x38e9f1a, 0x38e9f39),
                   (0x38e9f5e, 0x38e9f7d), (0x38e9fa2, 0x38e9fc9),
                   (0x38e9fee, 0x38ea015), (0x38ea03a, 0x38ea063)]:
        for j in range(32):
            cells.pop(("output", j), None)
        chain(lo, hi)
        result.extend(cells["output", j] for j in range(32))
    z = ["z"]
    assert x == (0x141 if flags & 2 else "z")
    assert result == (z * 24 + list(range(0x11f, 0x117, -1))
                      + z * 12 + (list(range(0x143, 0x157)) if flags & 1 else z * 20)
                      + z * 12 + (list(range(0x12d, 0x141)) if flags & 2 else z * 20)
                      + z * 31 + [0x48] + z * 31 + [0x49]
                      + (["sign"] * 31 + [x] if flags & 2 else z * 32))
    return result


def word(n):
    return n.to_bytes(32, "big")


def vectors(ins):
    buf = b""
    for length, count, flags, last in [(0, 0, 0, 128), (1, 1, 1, 127),
                                       (31, 3, 2, 255), (32, 4, 3, 128),
                                       (33, 5, 3, 127)]:
        src = dict(enumerate((0x1020304050607080).to_bytes(8, "little"), 0x118))
        src.update(enumerate(range(1, 21), 0x143))
        src.update(enumerate(range(21, 41), 0x12d))
        src.update({0x48: 129, 0x49: 66, 0x141: last, "sign": 255 if last >= 128 else 0, "z": 0})
        fixed = bytes(src[k] for k in static_fields(ins, flags))
        packed = b"\x55" * length + bytes(-length % 32)
        second = 256 + 32 + len(packed)
        data = (word(32) + word(256) + word(second) + fixed + word(length)
                + packed + word(count) + b"".join(word(2**64 - 1 - i) for i in range(count)))
        print(f"n={length} k={count} flags={flags} offset2={second} last={fixed[-32:].hex()} size={len(data)}")
        buf += data
    return buf


def main():
    target = Path("artifacts/node/115/hl-node")
    digest = sha256(target.read_bytes()).hexdigest()
    assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    print("node115", digest)
    for name, token in [
        ("alloy-sol-macro-input-1.8.1/src/input.rs", "Ok(ty) => Ok(Self::Type(ty))"),
        ("alloy-sol-macro-1.8.1/src/lib.rs", "input as alloy_sol_macro_input::SolInput"),
        ("alloy-sol-types-1.7.3/src/types/data_type.rs", "tokenize_int(*self.borrow())"),
    ]:
        raw = (vendor / name).read_bytes()
        assert token.encode() in raw
        print(name, sha256(raw).hexdigest())
    with target.open("rb") as f:
        elf = ELFFile(f)
        assert elf["e_machine"] == "EM_X86_64"

        def read(section, va, size):
            s = elf.get_section_by_name(section)
            off = va - s["sh_addr"]
            assert 0 <= off <= s["sh_size"] - size
            f.seek(s["sh_offset"] + off)
            return f.read(size)

        rela = elf.get_section_by_name(".rela.dyn")
        syms = elf.get_section(rela["sh_link"])
        rel = {a: (t & 0xffffffff, v if t == 8 else syms.get_symbol(t >> 32).name)
               for a, t, v in struct.iter_unpack("<QQq", rela.data())
               if a in (0x646e698, 0x64df508, 0x64df750)}
        assert rel == {0x646e698: (8, 0x38e93e0), 0x64df508: (6, "memcpy"), 0x64df750: (6, "memset")}
        key = read(".data.rel.ro", 0x646e680, 20)
        assert int.from_bytes(key, "big") == 0x80c
        fde = 0x121fddc
        header = read(".eh_frame", fde, 16)
        size, cie, delta, length = struct.unpack("<IIiI", header)
        start = fde + 8 + delta
        assert (size, fde + 4 - cie, start, length) == (80, 0x103d604, rel[0x646e698][1], 4564)
        body = read(".text", start, length)
    print(f"key={key.hex()} slot=646e698 RELATIVE={start:x} FDE={fde:x}:{header.hex()} end={start+length:x}")
    print("body", sha256(body).hexdigest())
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    cs.detail = True
    ins = {i.address: i for i in cs.disasm(body, start)}
    assert sum(i.size for i in ins.values()) == length

    def check(a, mnemonic, operand=""):
        i = ins[a]
        assert i.mnemonic == mnemonic and operand in i.op_str, hex(a)
        print(f"{a:x} {i.bytes.hex()} {mnemonic}")

    for a, dst in [(0x38e9729, 0x38e976e), (0x38e9750, 0x38e978f), (0x38e978d, 0x38e9752)]:
        check(a, "je" if a == 0x38e9750 else "jne", hex(dst))
    for a, off in [(0x38e9722, 0x142), (0x38e9749, 0x12c), (0x38e9786, 0x12c)]:
        check(a, "cmp", f"[rbp + {off:#x}], 1")
    check(0x38e9968, "lea", "rax, [rsp + 0x178]")
    check(0x38e9b81, "punpcklbw", "xmm1, xmm1")
    check(0x38e9b85, "pshuflw", "xmm1, xmm1, 0")
    check(0x38e9b8a, "pshufd", "xmm1, xmm1, 0x44")
    check(0x38e9b8f, "pcmpgtb", "xmm0, xmm1")
    check(0x38e9bb0, "call", "0x37be710")
    check(0x38e9bd4, "mov", "rbp, r12")
    check(0x38e9cca, "call", "0x37be710")
    check(0x38e9c62, "mov", "[rax], 0x20")
    for a in (0x38e9d26, 0x38e9d3d):
        check(a, "mov", "[rax + r14*8], 0x100")
    check(0x38e9dc7, "add", "rcx, 0x1f")
    check(0x38e9dea, "and", "rcx, 0xffffffffffffffe0")
    check(0x38e9dee, "add", "rcx, 0x20")
    check(0x38e9df9, "add", "rcx, qword ptr [rdx + rax*8 - 8]")
    for a in (0x38e9c91, 0x38e9d74, 0x38e9e38, 0x38e99b1, 0x38e99ca,
              0x38e99e3, 0x38e99fc, 0x38e9a44, 0x38ea08a, 0x38ea131):
        check(a, "bswap")
    for a, slot in [(0x38ea0ef, 0x64df508), (0x38ea10e, 0x64df750), (0x38ea191, 0x64df508)]:
        check(a, "call", "rip")
        assert a + ins[a].size + ins[a].disp == slot
        print(f"  {slot:x} GLOB_DAT {rel[slot][1]}")
    for a, reg in [(0x38e9ef5, 1), (0x38e9f39, 2), (0x38e9f7d, 3),
                   (0x38e9fc9, 4), (0x38ea015, 5), (0x38ea063, 6)]:
        check(a, "lea", f"r14, [r12 + {reg}]")
    check(0x38e98e4, "mov", "rbp, r12")
    check(0x38e98e7, "shl", "rbp, 5")
    check(0x38e9a63, "mov", "[rsp + 0x118], rbp")
    check(0x38ea189, "mov", "rdx, qword ptr [rsp + 0x118]")
    check(0x38ea07f, "mov", "rdx, qword ptr [rsp + 0x90]")
    check(0x38ea0f8, "and", "rax, 0x1f")
    check(0x38ea103, "sub", "rdx, rax")
    check(0x38ea10c, "xor", "esi, esi")
    check(0x38ea12e, "mov", "rax, rbp")
    data = vectors(ins)
    # Digest independently captured from the native sol! probe's stdout.
    assert sha256(data).hexdigest() == "03da6d683cf967feb12604c58b072d9d87e5e4195967b9b1fd891a407ecb2a23"
    print("vectors", len(data), sha256(data).hexdigest())
    if "--rust" in sys.argv:
        assert rust() == data
    # Redirect the signed lane's load to the adjacent address byte.
    a = 0x38e978f
    changed = bytearray(ins[a].bytes)
    changed[ins[a].disp_offset] ^= 1
    bad = next(cs.disasm(bytes(changed), a))
    assert bad.disp == 0x140 and ins[a].disp == 0x141
    try:
        static_fields({**ins, a: bad}, 3)
    except AssertionError:
        print(f"REJECT {a:x} {ins[a].bytes.hex()} -> {changed.hex()} signed source +141 -> +140")
    else:
        raise AssertionError("accepted corrupted signed source")


if __name__ == "__main__":
    main()
