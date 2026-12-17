"""Static #115 table extraction and comparison to the independently built crate."""
import hashlib
import json
import struct
import subprocess as sp
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

packet = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(target.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-010 #3914 l1-shared-03 node115", digest)
print("capstone", cs.__version__, "pyelftools", elftools.__version__,
      sp.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
elf = ELFFile(target.open("rb"))


def read(va, size):
    offset, = elf.address_offsets(va, size)
    elf.stream.seek(offset)
    data = elf.stream.read(size)
    assert len(data) == size
    return data


md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins = {}
# FDE VA, start and exclusive end from work/index/node-115-fde.tsv.
eh = elf.get_section_by_name(".eh_frame")
for fde, start, end in [
    (0x10c42e4, 0x1ed1180, 0x1ed3f0e),
    (0x10c6770, 0x1f53530, 0x1f541a5),
    (0x10c6b0c, 0x1f5c340, 0x1f5cc12),
    (0xce8ff4, 0x1d75560, 0x1d75b4c),
    (0xce9128, 0x1d76510, 0x1d7675a),
    (0xfdf920, 0x5c567c0, 0x5c56919),
    (0xfdfa34, 0x5c56dd0, 0x5c56f0b),
    (0xfdfabc, 0x5c571d0, 0x5c572a5),
]:
    length, cie, delta, size = struct.unpack("<IIiI", read(fde, 16))
    assert eh["sh_addr"] <= fde < fde + 4 + length <= eh["sh_addr"] + eh["sh_size"]
    assert fde + 4 - cie in (0xca6ed8, 0x103d604)
    assert fde + 8 + delta == start and size == end - start
    body = read(start, size)
    decoded = list(md.disasm(body, start))
    assert decoded[-1].address + decoded[-1].size == end
    ins.update((i.address, i) for i in decoded)
    print(f"FDE {fde:x} {start:x}..{end:x}", hashlib.sha256(body).hexdigest())


def check(a, mnemonic, operand):
    i = ins[a]
    assert (i.mnemonic, i.op_str) == (mnemonic, operand), (hex(a), i.mnemonic, i.op_str)
    print(f"{a:x} {i.bytes.hex()} {mnemonic} {operand}")


def edge(a, op, dst):
    assert dst in ins
    check(a, op, hex(dst))


edge(0x1ed135e, "ja", 0x1ed1580)
edge(0x1ed15af, "jae", 0x1ed15d0)
check(0x1ed15d0, "cmp", "rsi, 0x3a")
edge(0x1ed15d4, "jne", 0x1ed2efc)
check(0x1ed15e3, "mov", "qword ptr [r12 + 0x28], rax")
for site, test, success, loop in [
    (0x1ed15eb, 0x1ed15f0, 0x1ed15f3, 0x1ed12d0),
    (0x1f5379a, 0x1f537a2, 0x1f537a5, 0x1f5362b),
    (0x1f5c6fb, 0x1f5c700, 0x1f5c703, 0x1f5c53b),
]:
    edge(site, "call", 0x1d75560)
    check(test, "test", "rax, rax")
    edge(success, "je", loop)
check(0x1d75595, "movabs", "r12, 0x100002600")
check(0x1d75670, "mov", "byte ptr [rax + rsi], bpl")
check(0x1d75954, "movzx", "ebp, byte ptr [rdi + r8 - 1]")
edge(0x1d75946, "je", 0x1d75a7a)
check(0x1d75a7a, "xor", "eax, eax")
edge(0x1d75604, "je", 0x1d757ed)
edge(0x1d75819, "call", 0x1d76510)
check(0x1d76534, "cmp", "al, 0x30")
edge(0x1d76545, "ja", 0x1d76590)
check(0x1d765af, "cmp", "eax, 0x2e")
check(0x1d7660d, "cmp", "r8d, 0x65")
edge(0x5c56dde, "call", 0x5c567c0)
check(0x5c567fb, "cmp", "cl, 0x20")
check(0x5c56e5b, "add", "eax, -0x22")
check(0x5c56e5e, "cmp", "eax, 0x53")
edge(0x5c56e61, "ja", 0x5c56ead)
check(0x5c56e63, "movsxd", "rax, dword ptr [r12 + rax*4]")
check(0x5c56e67, "add", "rax, r12")
check(0x5c56e6a, "jmp", "rax")
check(0x5c56e77, "cmp", "word ptr [rsp], 1")
edge(0x5c56e72, "call", 0x5c571d0)
edge(0x5c56e7c, "jne", 0x5c56e10)
check(0x5c571e8, "cmp", "rcx, 3")
check(0x5c57236, "or", "r10w, word ptr [rcx + rax*2]")
check(0x5c5723f, "shl", "eax, 8")
check(0x5c57242, "or", "eax, r9d")
check(0x5c57245, "or", "eax, edx")
edge(0x5c57247, "js", 0x5c57270)


def rip(a):
    i = ins[a]
    mem = i.operands[-1].mem
    assert mem.base == cs.x86.X86_REG_RIP
    return a + i.size + mem.disp


rel = elf.get_section_by_name(".rela.dyn")
slots = {off: val for off, info, val in struct.iter_unpack("<QQq", rel.data()) if info == 8}
assert slots[rip(0x1d75802)] == slots[rip(0x1d759f7)] == 0x5c56dd0
hi, lo = [struct.unpack("<256h", read(slots[rip(a)], 512))
          for a in (0x5c57219, 0x5c57220)]
print("string slot", hex(rip(0x1d75802)), "hex tables",
      hex(slots[rip(0x5c57219)]), hex(slots[rip(0x5c57220)]))
dispatch = rip(0x1d7558e)
arms = {chr(i + 91): dispatch + d
        for i, d in enumerate(struct.unpack("<33i", read(dispatch, 132)))
        if dispatch + d != 0x1d7580a}
assert arms == {"[": 0x1d75648, "{": 0x1d75648, "f": 0x1d7568e,
                "n": 0x1d75780, "t": 0x1d7570f}
print("dispatch", hex(dispatch), {k: hex(v) for k, v in arms.items()})
table = rip(0x5c56df4)
offsets = list(struct.unpack("<84i", read(table, 336)))


def oracle(entries):
    targets = [table + d for d in entries]
    assert set(targets) == {0x5c56e10, 0x5c56ead, 0x5c56e6c}
    assert targets[ord("u") - 34] == 0x5c56e6c
    accept = [False] * 256
    for byte, dest in enumerate(targets, 34):
        accept[byte] = dest != 0x5c56ead
    # For the u0000 suffix vary one code-unit digit, keeping the other three zero.
    assert hi[48] == lo[48] == 0
    for digits in (hi, lo, hi, lo):
        accept.extend(x >= 0 for x in digits)
    return bytes(accept)


expected = oracle(offsets)
with tempfile.TemporaryDirectory(dir="work") as tmp:
    args = ["cargo", "+1.95.0", "build", "-j2", "--offline", "--locked",
            "--manifest-path", "src/node115-nonce-key-decode/Cargo.toml",
            "--features", "tuple", "--message-format=json", "--target-dir", tmp]
    artifacts = map(json.loads, sp.check_output(args, text=True).splitlines())
    lib, = [f for r in artifacts if r.get("target", {}).get("name") == "node115_nonce_key_decode"
            for f in r["filenames"] if f.endswith(".rlib")]
    probe = Path(tmp) / "probe"
    sp.run(["rustc", "+1.95.0", "--edition=2021", packet / "probe.rs",
            "--extern", "node115_nonce_key_decode=" + lib,
            "-L", "dependency=" + str(Path(lib).parent / "deps"), "-o", probe], check=True)
    actual = sp.check_output([probe])
assert actual == expected
print("escape + four hex lanes: 1280/1280, accepted per lane",
      [sum(actual[i:i+256]) for i in range(0, 1280, 256)])
offsets[ord("q") - 34] = offsets[ord("n") - 34]
diff = [i for i, (a, b) in enumerate(zip(actual, oracle(offsets))) if a != b]
assert diff == [113]
print("corrupt #115 escape table q -> n: mismatch at", diff)
