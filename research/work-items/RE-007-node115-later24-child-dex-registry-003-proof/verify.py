"""Offline #115 DEX action routing and child-map writer comparison. MIT."""
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

def _strict_object_pairs_262_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



if not __debug__:
    raise RuntimeError("run without -O")
D = Path("src/node115-dex-registry-user-switch")
U = Path("research/work-items/RE-001-i3920-dexreg-user-flags/main.rs")
NODE = Path("artifacts/node/115/hl-node")
digest = lambda b: hashlib.sha256(b).hexdigest()
for path, expected in [
    (NODE, "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"),
    (U, "d5ec77d05acdd9f35b8ea01f85f116e829bba2da9fe5005d5ee3baecb2342e98"),
    (D/"base/src/lib.rs", "c66ca549112c4c4acde841c0f44accf60ba30195f8129195286619a955fc9741"),
    (D/"base/src/l1_map.rs", "c4ed44f6483a084ee26d238bdef140f7f05ab1aaa7e39cfd87e70f264ebf5fa3"),
    (D/"base/Cargo.toml", "c149b6a9b24953cd6b23f56182c0e4ebfdb463159691246795772820475cf571"),
    (D/"Cargo.toml", "ce19a4f96b0626d652b6a0f3e96bf889a843c691d080bb6afcb273bbe7f5839a"),
    (D/"Cargo.lock", "51073df7d4f22d364a94752a7c8bd9be728594f53234d9e4e6ad9b2d4be1a08f"),
]:
    assert digest(path.read_bytes()) == expected, path
    print(path, expected)

elf = ELFFile(NODE.open("rb"))
assert elf["e_machine"] == "EM_X86_64"
text = elf.get_section_by_name(".text")
code = text.data()
eh = elf.get_section_by_name(".eh_frame")
frames = eh.data()
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
with open("work/index/node-115-fde.tsv") as f:
    index = {int(r["start_va"], 16): r for r in csv.DictReader(f, delimiter="\t")}
with open("research/catalogue/byte-coverage.json") as f:
    windows = {r["start"]: r for r in json.load(f, object_pairs_hook=_strict_object_pairs_262_2234)["windows"]}


def body(p):
    row = index[p]
    va = int(row["fde_va"], 16)
    # #115 .eh_frame FDEs use pcrel sdata4 initial locations.
    size, back, delta, length = struct.unpack_from("<IIiI", frames, va-eh["sh_addr"])
    assert size >= 13 and va+4-back == int(row["cie_va"], 16)
    assert va+8+delta == p and p+length == int(row["end_va"], 16)
    start = p-text["sh_addr"]
    data = code[start:start+length]
    assert len(data) == length
    return data


def decode(p, data):
    ins = {i.address-p: i for i in md.disasm(data, p)}
    assert sum(i.size for i in ins.values()) == len(data)
    return ins


slots = {0x64e6a68: 0x446af70, 0x64e6ad8: 0x446b3f0,
         0x64e7c88: 0x448d1f0, 0x64e7c90: 0x448d3b0, 0x64e7c98: 0x448cd50}
for r in elf.get_section_by_name(".rela.dyn").iter_relocations():
    slot = r["r_offset"]
    if slot in slots:
        assert r["r_info_type"] == 8 and r["r_addend"] == slots[slot]
        print(f"RELATIVE {slot:#x} -> {slots[slot]:#x} FDE={len(body(slots[slot]))}")
        slots.pop(slot)
    elif slot == 0x64dfb50:
        assert r["r_info_type"] == 6
        assert elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == "memcmp"
        memcmp = slot
assert not slots


def trace(p, data, base):
    ins = decode(p, data)

    def block(at, end, pattern):
        # Exact instruction sequence including all intervening writes and edges.
        for expected in pattern.split(";"):
            i = ins[at]
            actual = i.mnemonic + " " + i.op_str
            if i.mnemonic.startswith("j"):
                dest = i.operands[0].imm-p
                assert dest in ins
                actual = f"{i.mnemonic} {dest:x}"
            if i.mnemonic == "call":
                assert i.bytes[:2] == b"\xff\x15"
                actual = f"call {i.address+i.size+i.disp:x}"
            assert actual == expected, (hex(at), actual, expected)
            at += i.size
        assert at == end

    block(0, 0x32, "push rbp;push r15;push r14;push r13;push r12;push rbx;sub rsp, 0x2c8;"
          "mov r15, r8;mov r14, rdi;movabs rbp, 0x8000000000000000;"
          f"cmp byte ptr [rsi + {base+0x3da:#x}], 3;mov qword ptr [rsp + 0x128], rcx;jne 68")
    block(0x68, 0xd6, f"mov r13, rdx;mov r12, rsi;add rsi, {base:#x};"
          "mov rdx, qword ptr [rcx + 8];mov rcx, qword ptr [rcx + 0x10];mov bl, 1;"
          "lea rdi, [rsp + 0x10];mov qword ptr [rsp + 0x90], rsi;call 64e6a68;"
          "movzx eax, word ptr [rsp + 0x10];cmp eax, 0x1a2;jne 14c;"
          "mov rbx, qword ptr [rsp + 0x18];cmp qword ptr [rbx + 0x378], rbp;je 1f3;"
          "lea rax, [rbp + 1];cmp qword ptr [rbx + 0x408], rax;je 1f3;"
          "mov rsi, qword ptr [rbx + 0x50];lea rax, [rbp + 7];cmp qword ptr [r15], rax;jne 20d")
    block(0x20d, 0x250, "lea rdx, [r15 + 0x58];mov eax, dword ptr [r15 + 0x68];"
          "mov dword ptr [rsp + 0x140], eax;movups xmm0, xmmword ptr [r15 + 0x58];"
          "movaps xmmword ptr [rsp + 0x130], xmm0;mov eax, dword ptr [r15 + 0x68];"
          "mov dword ptr [rsp + 0x160], eax;movdqu xmm0, xmmword ptr [r15 + 0x58];"
          "movdqa xmmword ptr [rsp + 0x150], xmm0;mov r13, qword ptr [rbx + 0x70];"
          "test r13, r13;je 427")
    block(0x427, 0x42b, "xor eax, eax;jmp 487")
    block(0x487, 0x509, "movups xmm0, xmmword ptr [r15];movups xmm1, xmmword ptr [r15 + 0x10];"
          "movups xmm2, xmmword ptr [r15 + 0x20];movups xmm3, xmmword ptr [r15 + 0x30];"
          "movaps xmmword ptr [rsp + 0x150], xmm0;mov rcx, qword ptr [r15 + 0x50];"
          "mov qword ptr [rsp + 0x1a0], rcx;movdqu xmm0, xmmword ptr [r15 + 0x40];"
          "movdqa xmmword ptr [rsp + 0x190], xmm0;movaps xmmword ptr [rsp + 0x180], xmm3;"
          "movaps xmmword ptr [rsp + 0x170], xmm2;movaps xmmword ptr [rsp + 0x160], xmm1;"
          "mov byte ptr [rsp + 0x1a8], al;mov rcx, qword ptr [rsp + 0x150];xor rbp, rcx;"
          "test rcx, rcx;mov r13d, 5;cmovs r13, rbp;test r13, r13;je 56b;"
          "cmp r13, 1;je 53a;cmp r13, 2;jne 5fd")
    for tag, start, slot in [(0, 0x56b, 0x64e7c98), (1, 0x53a, 0x64e7c90), (2, 0x509, 0x64e7c88)]:
        block(start, start+0x2f+(2 if tag else 0),
              "movzx ebx, byte ptr [rsp + 0x158];mov rdi, qword ptr [rsp + 0x90];"
              "call 64e6ad8;movzx ecx, bl;lea rdi, [rsp + 0x10];lea rdx, [rsp + 0x130];"
              f"mov rsi, rax;call {slot:x}" + (";jmp 59a" if tag else ""))
    block(0x59a, 0x5ac, "cmp word ptr [rsp + 0x10], 0x1a2;jne 5ac;mov byte ptr [r14], 0xe;jmp 94e")
    return len(ins)


for p, base in [(0x2c4d2f0, 0x7c0), (0x55b8420, 0x7c0), (0x55b93f0, 0x1330)]:
    data = body(p)
    assert len(data) == 4040
    n = trace(p, data, base)
    print(f"caller {p:#x} 4040B {n} insns registry=+{base:#x} key=+0x58:20 value=+8",
          f"MIN+0 switch@{p+0x594:#x} MIN+1 second@{p+0x563:#x} MIN+2 first@{p+0x532:#x}")
    for name, offset in [("key", 0x220), ("flag", 0x50d), ("selector", 0x502), ("slot", 0x534)]:
        bad = bytearray(data)
        bad[offset] ^= 1
        try:
            trace(p, bytes(bad), base)
        except AssertionError:
            print(f"reject {name} +{offset:#x}")
        else:
            raise ValueError(name)


def registered(p):
    row = windows[p]
    data = body(p)
    assert row["component"] == "dex-registry" and row["end"] == p+len(data)
    assert digest(data) == row["target_body_sha256"]
    print(row["id"], digest(data))
    return data


getter = decode(0x446b3f0, registered(0x446b3f0))
assert [(i.mnemonic, i.op_str) for i in list(getter.values())[2:10]] == [
    ("cmp", "rsi, qword ptr [rdi + 0x10]"), ("jae", "0x446b41d"),
    ("imul", "rbx, rsi, 0x510"), ("add", "rbx, qword ptr [rdi + 8]"),
    ("mov", "word ptr [rsp], 0x156"), ("mov", "rdi, rsp"),
    ("call", "0x44e0810"), ("mov", "rax, rbx")]
switch = decode(0x448cd50, registered(0x448cd50))
assert [i.operands[0].imm for i in switch.values() if i.bytes[0] == 0xe8] == [
    0x455ada0, 0x455ada0, 0x3cd1190, 0x3f16e60]
print("row stride=0x510 switch direct calls=455ada0,455ada0,3cd1190,3f16e60")


def compare(obj, sec, p, expected, field):
    raw = sec.data()
    target = registered(p)
    assert digest(raw) == expected and len(raw) == len(target) == 444
    print("source", expected, raw.hex())
    rel = obj.get_section_by_name(".rela"+sec.name)
    syms = obj.get_section(rel["sh_link"])
    edges = []
    for r in rel.iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        name = sym.name or obj.get_section(sym["st_shndx"]).name
        off = r["r_offset"]
        kind = r["r_info_type"]
        assert r["r_addend"] == -4 and raw[off:off+4] == bytes(4)
        dest = p+off+4+struct.unpack_from("<i", target, off)[0]
        if name == "memcmp":
            label = "memcmp"
            assert target[off-2:off] == b"\xff\x15"
        else:
            assert target[off-1] == 0xe8 and body(dest)
            if "binary_search_by" in name:
                assert all(t in name for t in ("VecDeque", "4base6l1_map", "L1Map", "get_mut"))
                label = "base::l1_map::L1Map::get_mut/VecDeque::binary_search_by"
            else:
                assert "drop_in_place" in name and "DexError" in name
                label = "drop_in_place<DexError>"
        edges.append((off, kind, dest))
        print(f"+{off} R_X86_64_{ {9:'GOTPCREL',4:'PLT32',41:'GOTPCRELX'}[kind]} -4 {label} -> {dest:#x}")
    assert edges == [(195, 9, memcmp), (314, 4, 0x455ada0), (406, 4, 0x44e0810)]
    mask = {o+j for o, _, _ in edges for j in range(4)}
    diff = [i for i in range(444) if raw[i] != target[i]]
    assert set(diff) <= mask and len(diff) == 10
    store = decode(p, target)[410]
    assert store.mnemonic == "mov" and store.op_str == field
    print("434/444 raw 432/432 outside RELA diff", diff, "store", field)


def build(root):
    # Stage only public project inputs. The parent lock already includes this child.
    probe = root/"probe"
    (probe/"src").mkdir(parents=True)
    shutil.copytree(D/"base", probe/"base")
    shutil.copy(D/"Cargo.lock", probe)
    manifest = (D/"Cargo.toml").read_text().replace('path = "../', 'path = "../../../src/')
    (probe/"Cargo.toml").write_text(manifest.replace("codegen-units = 16", "codegen-units = 4"))
    (probe/"src/main.rs").write_text(U.read_text().replace("node115_base", "base"))
    env = dict(os.environ, CARGO_TARGET_DIR=str(root.resolve()/"out"), CARGO_INCREMENTAL="0",
               RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps")
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    cmd = ["cargo", "+1.95.0", "build", "-j2", "--release", "--offline", "--locked"]
    print(*cmd, flush=True)
    result = subprocess.run(cmd, cwd=probe, env=env, capture_output=True)
    if result.returncode:
        raise RuntimeError(result.stderr.decode()[-2000:])
    cases = {
        "set_first": (0x448d1f0, "fbf75abc1e5b17665a007201aa1e2150db188186a308ade482177ff8133b5b96",
                      "byte ptr [r13], bpl"),
        "set_second": (0x448d3b0, "4061ae08bfaf55a40573a6ce6f448de6a2dc567c2fb375b6f7c8779e6d1ce34b",
                       "byte ptr [r13 + 1], bpl"),
    }
    found = {}
    for path in sorted((root/"out/release/deps").glob("dex_registry_user_switch-*.rcgu.o")):
        data = path.read_bytes()
        if not data.startswith(b"\x7fELF"):
            continue
        obj = ELFFile(io.BytesIO(data))
        for sec in obj.iter_sections():
            if sec.name.startswith(".text."):
                for name in list(cases):
                    if sec.name.endswith(name):
                        assert name not in found
                        found[name] = (obj, sec)
    assert found.keys() == cases.keys()
    for name, case in cases.items():
        compare(*found[name], *case)


with tempfile.TemporaryDirectory(dir="work") as tmp:
    build(Path(tmp))
print("PASS 3 callers 9 routes 12 corruptions rejected 2 writer comparisons")
