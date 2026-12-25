"""RE-007 #3916. Static first-use miss and independent connected Rust stores."""
import csv
import hashlib
import itertools
import json
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

assert __debug__
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
INIT, EMPTY, VT = 0x44e9f40, 0x64fda80, 0x648c498
ONCE, COPY = 0x5c87d50, 0x44db370
READERS = (0x44895f0, 0x446bcd0, 0x448a370)
GET, RING = 0x4716be0, 0x455cb20
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(data, va=0):
    code = list(md.disasm(data, va))
    assert sum(i.size for i in code) == len(data)
    return code


def target(stream):
    assert hashlib.file_digest(stream, "sha256").hexdigest() == SHA
    print("#115", SHA)
    elf = ELFFile(stream)
    assert elf["e_machine"] == "EM_X86_64"

    def read(name, va, n):
        sec = elf.get_section_by_name(name)
        off = va - sec["sh_addr"]
        assert 0 <= off <= sec["sh_size"] - n
        stream.seek(sec["sh_offset"] + off)
        return stream.read(n)

    expected = {EMPTY: INIT, VT + 32: COPY, 0x64df9f0: ONCE}
    rela = elf.get_section_by_name(".rela.dyn")
    assert rela["sh_entsize"] == 24
    slots = {a: (t, v) for a, t, v in struct.iter_unpack("<QQq", rela.data())
             if a in expected}
    assert slots == {a: (8, v) for a, v in expected.items()}
    assert read(".data", EMPTY + 120, 4) == struct.pack("<I", 3)
    print("RELATIVE", " ".join(f"{a:x}->{v:x}" for a, v in expected.items()))
    bodies = {}
    with open("work/index/node-115-fde.tsv") as f:
        for row in csv.DictReader(f, delimiter="\t"):
            a = int(row["start_va"], 16)
            if a not in (*READERS, GET, RING, ONCE, COPY, INIT):
                continue
            p = int(row["fde_va"], 16)
            length, back, delta, n = struct.unpack("<IIiI", read(".eh_frame", p, 16))
            cie = read(".eh_frame", p + 4 - back, 25)
            assert (cie[8:12] == b"\x01zR\0" and cie[16] == 27 or
                    cie[8:14] == b"\x01zPLR\0" and cie[24] == 27)
            assert length >= 12 and p + 8 + delta == a and a+n == int(row["end_va"], 16)
            bodies[a] = read(".text", a, n)
    return bodies


def catalogue(body):
    windows = json.loads(Path("research/byte-windows/fp-fees.json").read_text())["windows"]
    w, = [w for w in windows if w["start"] == INIT]
    src = w["source"]
    off = src["offset"]
    prior = Path(src["path"]).read_bytes()[off:off+src["length"]]
    assert len(prior) == len(body) == w["end"] - INIT == 77
    for data, sha in [(prior, src["body_sha256"]), (body, w["target_body_sha256"])]:
        assert hashlib.sha256(data).hexdigest() == sha
    assert prior == body
    print("prior fees and target 77/77", w["target_body_sha256"])


def rust(tmp):
    args = ["--manifest-path", "src/node115-risk-position-readers/connected/Cargo.toml",
            "--locked", "--offline", "-j1", "--target-dir", tmp, "--quiet"]
    for profile in ([], ["--release"]):
        out = subprocess.check_output(["cargo", "+1.95.0", "test", *args, *profile,
                                       "--", "--test-threads=1"], text=True)
        assert "2 passed; 0 failed" in out
        print("release" if profile else "debug", "2 passed")
    obj = tmp / "connected.o"
    subprocess.run(["cargo", "+1.95.0", "rustc", *args, "--lib", "--release",
                    "--target", "x86_64-unknown-linux-gnu", "--", "-Ccodegen-units=1",
                    f"--emit=obj={obj.resolve()}"], check=True)
    with obj.open("rb") as f:
        elf = ELFFile(f)
        rel, = [s for s in elf.iter_sections() if s.name.startswith(".rela.data.")
                and "5EMPTY" in s.name]
        r, = rel.iter_relocations()
        assert r["r_offset"] == r["r_addend"] == 0 and r["r_info_type"] == 1
        assert elf.get_section(rel["sh_info"]).data()[120:124] == struct.pack("<I", 3)
        sym = elf.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
        sec = elf.get_section(sym["st_shndx"])
        assert "empty_user_state" in sec.name and sym["st_value"] == 0
        return sec.data()


def stores(data):
    ins = decode(data)
    assert ins[0].mnemonic == "mov" and ins[0].op_str == "rax, rdi" and ins[-1].mnemonic == "ret"
    zero = False
    result = {}
    for i in ins[1:-1]:
        if i.mnemonic == "xorps" and i.op_str == "xmm0, xmm0":
            zero = True
            continue
        dst, src = i.operands
        assert dst.type == cs.CS_OP_MEM and i.reg_name(dst.mem.base) == "rdi"
        assert not dst.mem.index and 0 <= dst.mem.disp <= 120 - dst.size
        if i.mnemonic == "mov":
            assert src.type == cs.CS_OP_IMM
            value = src.imm.to_bytes(dst.size, "little")
        else:
            assert i.mnemonic == "movups" and zero and i.reg_name(src.reg) == "xmm0"
            value = bytes(16)
        for j, b in enumerate(value, dst.mem.disp):
            assert j not in result
            result[j] = b
    return result


def compare(node, built):
    left, right = stores(node), stores(built)
    assert set(left) == set(range(116)) and set(right) == set(range(120))
    assert all(right[k] == v for k, v in left.items())
    image = bytes(left[k] for k in range(116))
    assert struct.unpack("<14QI", image) == (0, 8, 0, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0xf6401a, 0)
    return image


def sequence(code, va, expected):
    for item in expected.split("|"):
        i = code[va]
        observed = (i.mnemonic + " " + i.op_str).strip()
        assert observed == item, (hex(va), observed, item)
        va += i.size
    return va


def publication(code):
    sequence(code, 0x5c87d61,
        "mov qword ptr [rbp - 0x50], rcx|"
        "mov qword ptr [rbp - 0x48], rdx|"
        "mov rbx, rdi|"
        "mov eax, dword ptr [rdi]")
    sequence(code, 0x5c87d72, "test esi, esi|je 0x5c87e79")
    sequence(code, 0x5c87d88, "jmp 0x5c87d9d")
    sequence(code, 0x5c87d9d,
        "mov ecx, eax|"
        "and ecx, 3|"
        "mov edx, eax|"
        "and edx, 4|"
        "lea esi, [rcx - 2]|"
        "cmp esi, 2|"
        "jb 0x5c87d90")
    sequence(code, 0x5c87d90, "or edx, 1|lock cmpxchg dword ptr [rbx], edx|je 0x5c87e28")
    sequence(code, 0x5c87e28,
        "cmp ecx, 2|"
        "sete dl|"
        "mov dword ptr [rbp - 0x40], 0|"
        "mov byte ptr [rbp - 0x3c], dl|"
        "lea rsi, [rbp - 0x40]|"
        "mov rdi, qword ptr [rbp - 0x48]|"
        "mov rax, qword ptr [rbp - 0x50]|"
        "call qword ptr [rax + 0x20]|"
        "mov eax, dword ptr [rbp - 0x40]|"
        "xchg dword ptr [rbx], eax")
    sequence(code, 0x5c87e4c, "test al, 4|je 0x5c87e6a")
    sequence(code, 0x5c87e6a, "add rsp, 0x38|pop rbx|pop r12|pop r13|pop r14|pop r15|pop rbp|ret")
    p = sequence(code, COPY+8,
        "mov rax, qword ptr [rdi]|"
        "mov rbx, qword ptr [rax]|"
        "mov qword ptr [rax], 0|"
        "test rbx, rbx|"
        "je 0x44db3e7|"
        "cmp byte ptr [rsi + 4], 1|"
        "je 0x44db3f4|"
        "lea rdi, [rsp + 8]|"
        "call qword ptr [rbx]")
    regs, copied = {}, {}
    while p < 0x44db3de:
        i = code[p]
        dst, src = i.operands
        assert i.mnemonic in ("mov", "movups") and dst.size == src.size
        if src.type == cs.CS_OP_MEM:
            assert i.reg_name(src.mem.base) == "rsp" and not src.mem.index
            regs[dst.reg] = range(src.mem.disp-8, src.mem.disp-8+src.size)
        else:
            assert i.reg_name(dst.mem.base) == "rbx" and not dst.mem.index
            copied.update(enumerate(regs[src.reg], dst.mem.disp))
        p += i.size
    sequence(code, p, "add rsp, 0x80|pop rbx|ret")
    assert copied == dict(enumerate(range(120)))
    print("Once 3 -> 1 -> 0, vtable+32, published 120/120, defined 116/120")


def reader(code, a):
    def rip(p, mnemonic, dest, reg=None):
        i = code[p]
        op = i.operands[-1]
        assert i.mnemonic == mnemonic and i.reg_name(op.mem.base) == "rip"
        assert p+i.size+op.mem.disp == dest
        if reg:
            assert i.reg_name(i.operands[0].reg) == reg
        return p+i.size

    p = sequence(code, a+10, "add rdi, 0x60")
    if a == READERS[-1]:
        p = sequence(code, p, "mov rsi, rdx")
    p = sequence(code, p, "call 0x4716be0")
    p = sequence(code, rip(p, "mov", EMPTY+120, "ecx"), "test ecx, ecx")
    assert code[p].mnemonic == "jne"
    cold = code[p].operands[0].imm
    join = p + code[p].size
    p = rip(cold, "lea", EMPTY, "rcx")
    p = sequence(code, p, "mov qword ptr [rsp], rcx|mov rcx, rsp|mov qword ptr [rsp + 8], rcx")
    p = rip(p, "lea", EMPTY+120, "rdi")
    p = rip(p, "lea", VT, "rcx")
    p = rip(p, "lea", 0x648c4c0, "r8")
    p = sequence(code, p, "lea rdx, [rsp + 8]|mov esi, 1|mov rbx, rax")
    sequence(code, rip(p, "call", 0x64df9f0), f"mov rax, rbx|jmp {join:#x}")
    p = rip(sequence(code, join, "test rax, rax"), "lea", EMPTY, "rbx")
    p = sequence(code, p,
        "cmovne rbx, rax|"
        "mov qword ptr [rsp], r14|"
        "mov r14, qword ptr [rbx]|"
        "mov rax, r14|"
        "neg rax")
    assert code[p].mnemonic == "jno"
    ring = code[p].operands[0].imm
    p = sequence(code, ring, "mov rsi, rsp|mov rdi, rbx|call 0x455cb20|test al, 1")
    assert code[p].mnemonic == "jne"
    miss = code[p].operands[0].imm
    sequence(code, miss, "xor eax, eax|add rsp, 0x28|pop rbx|pop r14|ret")
    print(f"{a:x} cold={cold:x} join={join:x} jno->{ring:x} miss={miss:x} eax=0")


with open("artifacts/node/115/hl-node", "rb") as stream:
    bodies = target(stream)
node = bodies[INIT]
catalogue(node)
code = {i.address: i for a, data in bodies.items() for i in decode(data, a)}
sequence(code, GET+11, "mov rbx, qword ptr [rdi + 0x10]|test rbx, rbx|je 0x4716c95")
sequence(code, 0x4716c95, "xor eax, eax|add rsp, 0x18|pop rbx|pop r12|pop r14|pop r15|ret")
publication(code)
sequence(code, RING, "mov rax, qword ptr [rdi + 0x18]|test rax, rax|je 0x455cbbe")
sequence(code, 0x455cbbe, "xor edx, edx|xor r8d, r8d|jmp 0x455cbcb")
sequence(code, 0x455cbcb,
    "lea rcx, [r8 + r8*8]|"
    "shl rcx, 3|"
    "add rcx, qword ptr [rdi + 8]|"
    "sub rdx, r8|"
    "mov eax, 1|"
    "test rdx, rdx|"
    "je 0x455cc39")
sequence(code, 0x455cc39, "xor edx, edx|ret")
for a in READERS:
    reader(code, a)
with tempfile.TemporaryDirectory(dir="work") as d:
    built = rust(Path(d))
image = compare(node, built)
for label, data in [("target", node), ("connected", built)]:
    print(label, len(data), hashlib.sha256(data).hexdigest(), data.hex())
diff = [i for i, (x, y) in enumerate(itertools.zip_longest(node, built)) if x != y]
print("raw unequal offsets", *diff)
print("equal defined bytes", len(image), image.hex())
bad = bytearray(node)
bad[0x44e9f4b-INIT+3] ^= 1  # capacity immediate, 0 -> 1
try:
    compare(bytes(bad), built)
except AssertionError:
    print("rejected changed capacity at 44e9f4e")
else:
    raise AssertionError("accepted corrupt constructor")
