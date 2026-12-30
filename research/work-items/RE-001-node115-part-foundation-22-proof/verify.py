"""Run from the checkout root. Only the independent Rust probe is executed."""
import hashlib
import io
import subprocess
import tempfile
from pathlib import Path
from struct import unpack_from

import capstone
import elftools
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
SOURCE = Path("src/node115-limb-add-family/lib.rs")
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LEAF = "9b53b28d56b050e0fb3b421ec6eadfe83deb4d37b53dad0b4c3b0328190dcce4"
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def body(elf, start, size, fde, cie):
    # Both CIEs end their augmentation data in DW_EH_PE_pcrel | sdata4.
    frame = elf.get_section_by_name(".eh_frame")
    offset = fde - frame["sh_addr"]
    data = frame.data()
    length, back, delta, span = unpack_from("<IIiI", data, offset)
    require(12 <= length <= len(data) - offset - 4 and fde + 4 - back == cie, "FDE")
    ci = cie - frame["sh_addr"]
    prefix = {0x103d604: "1c00000000000000017a504c5200017810079b11244b051b1b",
              0xca6ed8: "1400000000000000017a5200017810011b"}[cie]
    require(data[ci:ci + len(prefix)//2].hex() == prefix, "CIE encoding")
    require((fde + 8 + delta, span) == (start, size), "FDE range")
    section = elf.get_section_by_name(".text")
    pos = start - section["sh_addr"]
    require(0 <= pos <= section["sh_size"] - size and section["sh_flags"] & 4, "text")
    elf.stream.seek(section["sh_offset"] + pos)
    raw = elf.stream.read(size)
    ins = list(MD.disasm(raw, start))
    require(ins[-1].address + ins[-1].size == start + size, "decode extent")
    print(f"FDE {fde:#x} [{start:#x},{start+size:#x}) {len(ins)} instructions {sha(raw)}", flush=True)
    return raw, ins


def decision(raw, start, leaf):
    # Enforce every decoded operand, including the call and both branch targets.
    expected = f"""lea rax, [rsp + 0x1b0]
lea rdx, [rsp + 0x1f0]
mov rcx, qword ptr [rsp + 0x1a0]
or rcx, qword ptr [rsp + 0x1a8]
cmovne rdx, rax
lea rdi, [rsp + 0xb0]
lea rsi, [rsp + 0x130]
call {leaf:#x}
cmp byte ptr [rsp + 0xd0], 0
mov rax, 0xffffffffffffffff
mov rsi, 0xffffffffffffffff
mov rcx, 0xffffffffffffffff
mov rdx, 0xffffffffffffffff
jne {start+0x7f:#x}
mov rdx, qword ptr [rsp + 0xb0]
mov rcx, qword ptr [rsp + 0xb8]
mov rsi, qword ptr [rsp + 0xc0]
mov rax, qword ptr [rsp + 0xc8]
mov rdi, qword ptr [rsp + 0x410]
cmp qword ptr [rsp + 0x408], rdx
sbb rdi, rcx
mov rdi, qword ptr [rsp + 0x418]
sbb rdi, rsi
mov rdi, qword ptr [rsp + 0x420]
sbb rdi, rax
jae {start+0xd8:#x}""".splitlines()
    decoded = list(MD.disasm(raw, start))
    require(sum(i.size for i in decoded) == 170 and len(decoded) == len(expected), "length")
    for i, want in zip(decoded, expected):
        require(f"{i.mnemonic} {i.op_str}" == want, f"{i.address:#x} {i.mnemonic} expected {want}")
    return decoded


def dump(ins):
    for i in ins:
        print(f"{i.address:x} {i.bytes.hex():18} {i.mnemonic} {i.op_str}".rstrip(), flush=True)


def inspect():
    binary = Path("artifacts/node/115/hl-node").read_bytes()
    require(sha(binary) == DIGEST, "target")
    print("RE-001 #3906 node #115", DIGEST, "capstone", capstone.__version__, "elftools", elftools.__version__, flush=True)
    elf = ELFFile(io.BytesIO(binary))
    for leaf, fde in [(0x29fc880, 0xd78350), (0x4fb12f0, 0xf3b5c0)]:
        raw, ins = body(elf, leaf, 49, fde, 0xca6ed8)
        require(sha(raw) == LEAF and ins[-1].mnemonic == "ret", "carry leaf")
        if leaf == 0x29fc880:
            dump(ins)
    for base, fde, leaf in [(0x2a1dd50, 0x116b584, 0x29fc880),
                            (0x4fb7b60, 0x1313640, 0x4fb12f0),
                            (0x4fb8990, 0x13136f4, 0x4fb12f0)]:
        raw, ins = body(elf, base, 3617, fde, 0x103d604)
        start = base + 0xa33
        by_va = {i.address: i for i in ins}
        window = raw[0xa33:0xadd]
        seq = decision(window, start, leaf)
        require(all(i.address in by_va for i in seq), "instruction boundary")
        require(by_va[start-5].mnemonic == "call", "entry after call")
        require({start+0xaa, start+0xd8} <= by_va.keys(), "successor")
        print(f"call {seq[7].address:#x} -> {leaf:#x} fall {start+0xaa:#x} taken {start+0xd8:#x}", flush=True)
        print(window.hex(), flush=True)
        if base == 0x2a1dd50:
            dump(seq)
        # Corrupt a real branch after authentication, keeping both successors intact.
        mutant = bytearray(window)
        mutant[-2] ^= 1
        try:
            decision(bytes(mutant), start, leaf)
        except ValueError as err:
            require("jb expected jae" in str(err), "wrong rejection")
            print("rejected", err, flush=True)
        else:
            raise ValueError("inverted comparison accepted")


def limbs(x):
    return [(x >> shift) & ((1 << 64) - 1) for shift in range(0, 256, 64)]


def compare():
    maximum = (1 << 256) - 1
    edges = [0, 1, maximum - 1, maximum]
    for bit in (63, 64, 127, 128, 191, 192, 255):
        edges.extend([(1 << bit) - 1, 1 << bit])
    cases, expected = [], []
    for x in edges:
        for y in edges:
            for selector in (0, 1, 1 << 127, (1 << 128) - 1):
                z = maximum - y
                total = x + (y if selector else z)
                limit = min(maximum, total)
                for candidate in sorted({0, maximum, total & maximum, limit,
                                         max(0, limit - 1), min(maximum, limit + 1)}):
                    row = limbs(x) + limbs(y) + limbs(z) + limbs(candidate) + limbs(selector)[:2]
                    cases.append(" ".join(map(str, row)))
                    expected.append(" ".join(map(str, [int(candidate >= limit)] + limbs(total))))
    rust = ["rustc", "+1.95.0"]
    print("selected_sum.rs", sha(SOURCE.with_name("selected_sum.rs").read_bytes()), flush=True)
    print(subprocess.check_output(rust + ["-V"], text=True).strip(), "lib.rs", sha(SOURCE.read_bytes()), flush=True)
    flags = ["--edition=2021", "-O", "-C", "overflow-checks=yes"]
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        lib = Path(tmp) / "libnode115_limb_add_family.rlib"
        exe = Path(tmp) / "probe"
        subprocess.run(rust + flags + ["--crate-name=node115_limb_add_family", "--crate-type=rlib",
                                       SOURCE, "-o", lib], check=True)
        subprocess.run(rust + flags + [PACKET / "probe.rs", "--extern",
                                       f"node115_limb_add_family={lib}", "-o", exe], check=True)
        result = subprocess.check_output([exe], input="\n".join(cases)+"\n", text=True)
    for row, want, got in zip(cases, expected, result.splitlines(), strict=True):
        require(want == got, f"{row}: {want} != {got}")
    print(len(cases), "Rust decision + scratch matches, taken", sum(v.startswith("1 ") for v in expected),
          "output sha256", sha(result.encode()), flush=True)


if __name__ == "__main__":
    inspect()
    compare()
