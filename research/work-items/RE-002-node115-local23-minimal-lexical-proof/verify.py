"""Static node #115 decimal caller proof. Only the local source probe runs."""
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

packet = Path(__file__).parent
vendor = Path("src/node115-db/vendor")
lex = vendor / "minimal-lexical-0.2.1"
nom = vendor / "nom-7.1.3"
digest = lambda b: hashlib.sha256(b).hexdigest()
node = Path("artifacts/node/115/hl-node").read_bytes()
assert digest(node) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest(node))
elf = ELFFile(io.BytesIO(node))
assert elf["e_machine"] == "EM_X86_64"
text = elf.get_section_by_name(".text")
base, code = text["sh_addr"], text.data()
windows = json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())["windows"]
md = Cs(CS_ARCH_X86, CS_MODE_64)


def window(start):
    w, = [w for w in windows if w["start"] == start and w["target"] == "node115"]
    body = code[start-base:w["end"]-base]
    assert len(body) == w["bytes"] and digest(body) == w["target_body_sha256"]
    print(f'{start:#x} len={len(body)} sha256={digest(body)}')
    return {a: (n, op, args) for a, n, op, args in md.disasm_lite(body, start)}


def sequence(ins, addr, expected):
    for item in expected.split("|"):
        size, op, args = ins[addr]
        assert (op + " " + args).strip() == item, (hex(addr), op, args)
        addr += size
    return addr


def rip(addr, opcode):
    off = addr - base
    assert code.startswith(opcode, off)
    end = addr + len(opcode) + 4
    return end + struct.unpack_from("<i", code, end-base-4)[0]


rela = elf.get_section_by_name(".rela.dyn").data()
slots = {s: v for s, kind, v in struct.iter_unpack("<QQq", rela) if kind == 8}
entry, helper = 0x16876b0, 0x167c730
slot, = [s for s, v in slots.items() if v == entry]
assert slot == 0x64e0048
# Include overlapping raw candidates, then require decoded instruction boundaries.
indirect = bytes.fromhex("ff15")
sites = [base+m.start() for m in re.finditer(b"(?=\xff\x15)", code)
         if rip(base+m.start(), indirect) == slot]
starts = [0x14c4770, 0x162c890, 0x1630c90, 0x3be4ba0, 0x43099f0, 0x5cae930]
assert sites == [0x14c47dc, 0x162c92a, 0x16319b6, 0x3be4c00, 0x4309a48, 0x5caf403]
for start, site in zip(starts, sites):
    assert window(start)[site][:2] == (6, "call")
print("ff15", *map(hex, sites), "RELATIVE", hex(slot), "->", hex(entry))

caller = window(entry)
compute = window(helper)
for site, dest in [(0x16876fb, 0x16822e0), (0x16878c5, 0x1681ea0)]:
    s = rip(site, indirect)
    assert caller[site][:2] == (6, "call") and slots[s] == dest
    window(dest)
    print(f"{site:#x} RELATIVE {s:#x} -> {dest:#x}")
sequence(caller, 0x16876ee, "lea rdi, [rbp - 0x348]|mov rsi, r15|mov rdx, r13")
sequence(caller, 0x1687701, "movzx ebx, byte ptr [rbp - 0x337]|cmp bl, 2|jne 0x1687752")
sequence(caller, 0x1687764, "mov r12, qword ptr [rbp - 0x348]|mov r14, qword ptr [rbp - 0x340]")
calls = [a for a, (_, op, args) in caller.items() if (op, args) == ("call", hex(helper))]
assert calls == [0x1687793, 0x16877b4, 0x16878a4]
retry = (
    "mov rdi, r12|mov rsi, r14|call 0x167c730|test edx, edx|setns cl|test bl, cl|"
    "je 0x16878a9|inc r14|mov rdi, r12|mov rsi, r14|mov r14, rax|mov rbx, rdx|"
    "call 0x167c730|cmp r14, rax|sete al|cmp ebx, edx|sete cl|test al, cl|"
    "mov r12, qword ptr [rbp - 0x38]|mov r11d, dword ptr [rbp - 0x2c]|"
    "mov rdx, rbx|mov rax, r14|je 0x16878b5|jmp 0x16878fd"
)
assert sequence(caller, 0x168778d, retry) == 0x16877df
assert sequence(caller, 0x168789e, (
    "mov rdi, r12|mov rsi, r14|call 0x167c730|test edx, edx|"
    "mov r12, qword ptr [rbp - 0x38]|mov r11d, dword ptr [rbp - 0x2c]|"
    "jns 0x16878fd|mov ebx, r11d|lea rdi, [rbp - 0x348]|mov rsi, r15|mov rdx, r13"
)) == 0x16878c5
print("calls", *map(hex, calls), "->", hex(helper), "q:rdi w:rsi result:rax,edx")
print("parse_number +0:q64 +8:w64 +17:flag/2; unequal retry or negative first -> 0x16878b5")

# Flip only the mismatch branch condition in a private copy, after hash checks.
bad_branch = bytearray(code[0x16877d4-base:0x16877da-base])
assert bad_branch[:2] == bytes.fromhex("0f84")
bad_branch[1] ^= 1
a, n, op, args = next(md.disasm_lite(bytes(bad_branch), 0x16877d4))
assert (op, args) == ("jne", "0x16878b5")
try:
    sequence({**caller, a: (n, op, args)}, 0x168778d, retry)
except AssertionError as error:
    assert error.args[0] == (hex(a), op, args)
    print("corrupt 0x16877d4 je -> jne rejected")
else:
    raise AssertionError("inverted fallback accepted")

sequence(compute, 0x167c736, "cmp rdi, -0x156")
sequence(compute, 0x167c74e, "cmp rdi, 0x134")
sequence(compute, 0x167c76e, "mov r11, rdi|shl r11, 4|mov rcx, qword ptr [rip + 0x4e6571c]|mov rax, rsi|mul qword ptr [rcx + r11 + 0x1560]")
sequence(compute, 0x167c799, "add rcx, r11|mov rax, rsi|mul qword ptr [rcx + 0x1568]")
sequence(compute, 0x167c7bc, "cmp r10, -1|jne 0x167c7ca|xor eax, eax|mov edx, 0xffffffff|ret")
table_slot = rip(0x167c775, bytes.fromhex("488b0d"))
assert table_slot == 0x64e1e98
rows = re.findall(r"\((0x\w+), (0x\w+)\),\s+// 5\^(-?\d+)", (lex/"src/table_lemire.rs").read_text())
assert [int(q) for _, _, q in rows] == list(range(-342, 309))
source = b"".join(struct.pack("<QQ", int(h, 16), int(l, 16)) for h, l, _ in rows)
ro = elf.get_section_by_name(".rodata")
data = ro.data()


def differences(address):
    off = address - ro["sh_addr"]
    actual = data[off:off+len(source)]
    assert len(actual) == len(source)
    return digest(actual), [i for i, (x, y) in enumerate(zip(source, actual)) if x != y]


address = slots[table_slot]
actual_hash, diff = differences(address)
assert address == 0x46f8d0 and not diff and actual_hash == digest(source)
assert node.count(source) == 1
print(f"RELATIVE {table_slot:#x} -> {address:#x} +16*(q+342) rows={len(rows)} unique full copy")
print("vendor", digest(source), "target", actual_hash, "diff", diff)
_, bad = differences(address + 16)
assert bad
print("corrupt addend +16 rejected, differing bytes", len(bad), "first", bad[0])

assert "[dependencies.minimal-lexical]" in (nom/"Cargo.toml").read_text()
for mode in ("complete", "streaming"):
    s = (nom/f"src/number/{mode}.rs").read_text()
    assert s.count("minimal_lexical::parse_float") == 2
    active = re.sub(r"/\*.*?\*/", "", s, flags=re.S)
    assert "minimal_lexical" not in active
    assert active.count("let (i, s) = recognize_float_or_exceptions(input)?;\n  match s.parse_to()") == 2
traits = (nom/"src/traits.rs").read_text()
assert "from_utf8(self).ok().and_then(|s| s.parse().ok())" in traits and "self.parse().ok()" in traits
print("nom 7.1.3 complete+streaming: four commented calls, four active ParseTo paths")
with tempfile.TemporaryDirectory(dir="work") as tmp:
    out = Path(tmp)
    rust = ["rustc", "+1.95.0"]
    subprocess.run(rust + ["--edition=2018", "--crate-name", "minimal_lexical", "--crate-type",
                           "rlib", "--cfg", 'feature="std"', "--cap-lints", "allow",
                           lex/"src/lib.rs", "--out-dir", out], check=True)
    subprocess.run(rust + ["--edition=2021", packet/"probe.rs", "--extern",
                           f"minimal_lexical={out}/libminimal_lexical.rlib", "-o", out/"probe"], check=True)
    print(subprocess.check_output([out/"probe"], text=True), end="")
