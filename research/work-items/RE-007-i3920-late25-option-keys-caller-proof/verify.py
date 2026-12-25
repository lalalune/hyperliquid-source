# SPDX-License-Identifier: MIT
"""RE-007 #3920. Run from repository root. Only independently authored Rust runs."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SRC = Path("src/node115-dex-registry-l1map-option-keys")
MD = Cs(CS_ARCH_X86, CS_MODE_64)
MD.detail = True


def digest(data):
    return hashlib.sha256(data).hexdigest()


def signed(data, off):
    return struct.unpack_from("<i", data, off)[0]


def decode(data, start):
    ops = list(MD.disasm(data, start))
    assert sum(i.size for i in ops) == len(data)
    return {i.address: i for i in ops}


def check(ops, addr, pattern):
    for item in pattern.split(";"):
        ins = ops[addr]
        actual = (ins.mnemonic + ins.op_str).replace(" ", "")
        assert actual == item.replace(" ", ""), (hex(addr), actual, item)
        addr += ins.size
    return addr


def edge(ops, addr, mnemonic):
    i = ops[addr]
    assert i.mnemonic == mnemonic and i.operands[0].type == 2
    return i.operands[0].imm


def collector(window):
    a = window["start"]
    body = function(a, window["end"])
    s = window["source"]
    obj = Path(s["path"]).read_bytes()[s["offset"]:][:s["length"]]
    assert len(body) == len(obj) == 789
    assert digest(obj) == s["body_sha256"] == "d7a298527026d294611a665413f0ae15642a8c026fc71f938ccb5f7660641cbc"
    assert digest(body) == window["target_body_sha256"]
    fields = (96, 234, 251, 484, 630, 747, 777, 785)
    mask = {j for off in fields for j in range(off, off + 4)}
    diff = {j for j in range(789) if body[j] != obj[j]}
    assert diff <= mask and len(diff) == (29 if a == 0x22b2750 else 27)
    ops = decode(body, a)
    for off in fields:
        assert obj[off:off+4] == bytes(4)
        assert any(i.mnemonic == "call" and i.address + i.size == a + off + 4
                   and (i.imm_size or i.disp_size) == 4 for i in ops.values())
    check(ops, a+0x10b, "mov qword ptr [rax],1;mov qword ptr [rax+8],r12")
    check(ops, a+0x170, "mov qword ptr [r13+rbx-8],1;mov qword ptr [r13+rbx],rbp")
    print(f"{a:#x} target={digest(body)} candidate={digest(obj)}")
    print("raw differences", *sorted(diff), "outside fields", len(diff-mask))


def caller(start, end, table, arm, site, dest, loop, join, visit, helper, inner):
    ops = decode(function(start, end), start)
    first = start == 0x2c37ee0
    vec = 0x48 if start == 0x558a600 else 0x38
    it = vec + 0x28
    cap, data, ctx = {0x2c37ee0: (48, 32, 80), 0x5589950: (40, 32, 88),
                      0x558a600: (48, 40, 96)}[start]
    load = ops[start + (0x23 if first else 0x26)]
    assert load.mnemonic == "lea" and load.address + load.size + load.disp == table
    check(ops, start+0x11, f"mov r13,rcx;mov ebp,edx;mov qword ptr [rsp+{ctx:#x}],rsi"
          + ("" if first else ";mov r14,rdi"))
    check(ops, load.address+7, "movsxd rcx,dword ptr [rax+rcx*4];add rcx,rax;movzx r12d,bpl"
          + (";mov qword ptr [rsp+0x28],rdi" if first else "") + ";jmp rcx")
    assert table + signed(read(table+24, 4), 0) == arm
    base = "rdi" if first else "r14"
    branch = check(ops, arm, f"mov rax,qword ptr [{base}+0x6c8];mov rcx,rax;neg rcx")
    ring = edge(ops, branch, "jno")
    flag = "r8b" if first else "dil"
    p = check(ops, branch+2, f"mov rax,qword ptr [{base}+0x6d0];xor ecx,ecx;mov rsi,rax;"
              f"test rax,rax;setne {flag}")
    q = edge(ops, p, "je")
    assert check(ops, p+2, f"mov rsi,qword ptr [{base}+0x6e0]") == q
    p = check(ops, q, f"mov rdx,qword ptr [{base}+0x6d8];mov cl,{flag};xor edi,edi;mov r8,rcx")
    stores = edge(ops, p, "jmp")
    p = check(ops, ring, f"mov rdx,qword ptr [{base}+0x6e0];test rdx,rdx")
    empty = edge(ops, p, "je")
    split = check(ops, empty, "xor ecx,ecx;xor eax,eax;xor esi,esi")
    p = check(ops, p+6, f"mov rcx,qword ptr [{base}+0x6d8];xor esi,esi;cmp rcx,rax;"
              "cmovae rsi,rax;sub rcx,rsi;mov rdi,rax;sub rdi,rcx;mov rsi,rdx;sub rsi,rdi")
    assert edge(ops, p, "ja") == split
    p = check(ops, p+6, "add rdx,rcx;xor esi,esi;mov rax,rdx")
    assert edge(ops, p, "jmp") == split
    storage = ("mov rdx,qword ptr [rsp+0x28];mov rdx,qword ptr [rdx+0x6d0]" if first
               else "mov rdx,qword ptr [r14+0x6d0]")
    assert check(ops, split, storage + ";imul rdi,rcx,0xb8;add rdi,rdx;imul rax,rax,0xb8;"
                 "add rax,rdx;imul rcx,rsi,0xb8;add rcx,rdx;mov r8d,2") == stores
    p = stores
    for n, reg in enumerate(("r8", "rdi", "rax", "rdx", "rcx", "0", "rax", "rdx", "rsi")):
        p = check(ops, p, f"mov qword ptr [rsp+{it+n*8:#x}],{reg}")
    assert check(ops, p, f"lea rdi,[rsp+{vec:#x}];lea rsi,[rsp+{it:#x}]") == site
    assert edge(ops, site, "call") == dest
    p = check(ops, site+5, "cmp bpl,2")
    dispatch = edge(ops, p, "jae")
    p = check(ops, dispatch, "add r12d,-3;cmp r12d,2")
    if not first:
        p = check(ops, p, f"mov qword ptr [rsp+{vec-8:#x}],r14")
    assert edge(ops, p, "jae") > visit
    p = check(ops, p+6, f"mov rax,qword ptr [rsp+{vec:#x}];mov qword ptr [rsp+{cap:#x}],rax;"
              f"mov rax,qword ptr [rsp+{vec+8:#x}];mov qword ptr [rsp+{data:#x}],rax;"
              f"mov rbx,qword ptr [rsp+{vec+16:#x}];test rbx,rbx")
    cleanup = edge(ops, p, "je")
    ptr = "r14" if first else "rax"
    p = check(ops, p+6, f"shl rbx,4;mov {ptr},qword ptr [rsp+{data:#x}];add rbx,{ptr};cmp bpl,4")
    assert edge(ops, p, "jne") > visit
    cur = "r14" if first else "rbp"
    buf = "rbp" if first else "r13"
    q = check(ops, p+6, f"lea {buf},[rsp+{it:#x}]" + ("" if first else ";mov rbp,rax"))
    assert ops[q].mnemonic == "nop" and q+ops[q].size == loop
    p = check(ops, loop, f"mov r15,qword ptr [{cur}];mov r12,qword ptr [{cur}+8];mov rdx,r12;test r15,r15")
    assert edge(ops, p, "jne") == join
    # Tag zero is reachable from other producers sharing this consumer.
    length = 0x1340 if start == 0x5589950 else 0x7d0
    owner, rows = ("rax", "r13") if first else ("r14", "r14")
    q = p+2
    if first:
        q = check(ops, q, "mov rax,qword ptr [rsp+0x28]")
    q = check(ops, q, f"cmp r12,qword ptr [{owner}+{length:#x}]")
    assert edge(ops, q, "jae") in ops
    q = check(ops, q+6, f"mov {rows},qword ptr [{owner}+{length-8:#x}];"
              f"mov word ptr [rsp+{it:#x}],0x156;mov rdi,{buf}")
    assert edge(ops, q, "call") == 0x44e0810
    q = check(ops, q+5, f"imul rax,r12,0x510;mov rdx,qword ptr [{rows}+rax+0x58]")
    if not first:
        q = check(ops, q, f"mov r14,qword ptr [rsp+{vec-8:#x}]")
    assert q == join
    p = check(ops, join, f"xor r15,1;mov rcx,qword ptr [rsp+{ctx:#x}];mov eax,dword ptr [rcx+0x10];"
              f"mov dword ptr [rsp+{it+16:#x}],eax;movups xmm0,xmmword ptr [rcx];"
              f"movaps xmmword ptr [rsp+{it:#x}],xmm0")
    p = check(ops, p, ("mov rdi,qword ptr [rsp+0x28]" if first else "mov rdi,r14")
              + f";mov rsi,{buf};mov rcx,r15;mov r8,r12")
    if first:
        assert ops[p].mnemonic == "lea" and ops[p].op_str.startswith("r9,")
        p += ops[p].size
    assert p == visit
    assert edge(ops, visit, "call") == helper
    p = check(ops, visit+5, f"add {cur},0x10;cmp {cur},rbx")
    if not first:
        p = check(ops, p, f"mov r14,qword ptr [rsp+{vec-8:#x}]")
    assert edge(ops, p, "jne") == loop and edge(ops, p+2, "jmp") == cleanup
    p = check(ops, cleanup, f"mov rsi,qword ptr [rsp+{cap:#x}];test rsi,rsi;"
              f"mov rdi,qword ptr [rsp+{data:#x}]")
    exit_addr = edge(ops, p, "je")
    p = check(ops, p+2, "shl rsi,4;xor edx,edx")
    assert ops[p].mnemonic == "call" and p+ops[p].size == exit_addr
    assert exit_addr + ops[p].disp == 0x64df4a0
    sub = decode(function(helper, helper+705), helper)
    p = check(sub, helper+14, "mov r9,r8;mov r8,rcx;mov rbx,rdx;mov r14,rsi;mov r15,rdi;"
              "mov qword ptr [rsp+0x10],0;mov qword ptr [rsp],0;lea rdi,[rsp+0x20];"
              "mov rsi,r15;mov rdx,r14;mov rcx,rbx")
    assert edge(sub, p, "call") == inner
    print(f"{start:#x}..{end:#x} table={table:#x}[6]->{arm:#x} vec=+{vec:#x} iter=+{it:#x} "
          f"{site:#x}->{dest:#x} empty->{cleanup:#x} loop={loop:#x} tag1->{join:#x} "
          f"{visit:#x}->{helper:#x}->{inner:#x}")
    bad = bytearray(ops[join].bytes)
    bad[-1] ^= 1
    try:
        check(decode(bytes(bad), join), join, "xor r15,1")
    except AssertionError:
        return
    raise AssertionError("corrupt tag inversion accepted")


def candidate(tmp):
    lib = tmp / "lib.rs"
    lib.write_text('use std::hint::black_box;\n' + ''.join(
        f'#[path="{(SRC / "l/src" / (name+".rs")).resolve()}"] pub mod {name};\n'
        for name in ("l1map", "keys")))
    src = tmp / "probe.rs"
    src.write_text(f'#[path="{(SRC / "b/src/selector6.rs").resolve()}"] mod selector6;\n' + """
use dex_registry_option_keys::{keys::Value176, l1map::L1Map};
#[no_mangle]
pub fn project(m: &L1Map<u64,Value176>, c: &[u8;20], f: fn([u8;20],u64,u64,u64)) {
    selector6::mode_four(m,c,f);
}
""")
    native = ["rustc", "+1.95.0", "--edition=2021"]
    dep, test = tmp / "libnative.rlib", tmp / "test"
    subprocess.run(native + ["--crate-name=dex_registry_option_keys", "--crate-type=lib",
                             lib, "-o", dep], check=True)
    subprocess.run(native + ["--test", SRC / "b/src/selector6.rs", "--extern",
                             f"dex_registry_option_keys={dep}", "-o", test], check=True)
    result = subprocess.check_output([test, "--test-threads=1"], text=True)
    assert "4 passed; 0 failed" in result
    print("native Rust 4/4 passed: empty ring/tree, exact end, wrapped full ring, multi-level tree")
    flags = ["rustc", "+1.95.0", "--edition=2021", "--crate-type=lib", "--target",
             "x86_64-unknown-linux-gnu", "-Copt-level=3", "-Coverflow-checks=yes"]
    rlib, obj = tmp / "libprobe.rlib", tmp / "adapter.o"
    subprocess.run(flags + ["--crate-name", "dex_registry_option_keys", lib, "-o", rlib], check=True)
    subprocess.run(flags + ["--extern", f"dex_registry_option_keys={rlib}", "--emit=obj",
                            src, "-o", obj], check=True)
    with obj.open("rb") as f:
        elf = ELFFile(f)
        syms = elf.get_section_by_name(".symtab")
        sym, = syms.get_symbol_by_name("project")
        code = elf.get_section(sym["st_shndx"]).data()
        assert sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0
        assert sym["st_size"] == len(code) == 259
        assert digest(code) == "cf1316ba004d668af24d34e4d8f30fd3812583426d2979b7891f2b064ae2d3e8"
        rel = elf.get_section_by_name(".rela.text.project")
        call, = [r for r in rel.iter_relocations() if r["r_offset"] == 0x1e]
        assert call["r_info_type"] == 9 and call["r_addend"] == -4
        assert "dex_registry_option_keys4keys4keys" in syms.get_symbol(call["r_info_sym"]).name
        ops = decode(code, 0)
        check(ops, 0xe, "mov r15,rdx;mov r12,rsi;mov rsi,rdi;lea rdi,[rsp+0x10];call qword ptr [rip];"
              "mov rbx,qword ptr [rsp+0x10];mov rax,qword ptr [rsp+0x18];mov qword ptr [rsp+8],rax;"
              "mov rbp,qword ptr [rsp+0x20];test rbp,rbp;je 0x94;shl rbp,4;"
              "mov r14,qword ptr [rsp+8];add rbp,r14;lea r13,[rsp+0x38]")
        check(ops, 0x50, "cmp qword ptr [r14],0;je 0xbf;mov rcx,qword ptr [r14+8];"
              "mov eax,dword ptr [r12+0x10];mov dword ptr [r13+0x10],eax;"
              "movups xmm0,xmmword ptr [r12];movups xmmword ptr [r13],xmm0")
        check(ops, 0x80, "mov rdi,r13;mov rsi,rcx;xor edx,edx;call r15;add r14,0x10;"
              "cmp r14,rbp;jne 0x50;test rbx,rbx;je 0xb0;shl rbx,4")
        print(f"project STT_FUNC 0..0x103 sha256={digest(code)} GOTPCREL@0x1e=keys::keys "
              "empty->0x94 loop=0x50 callback@0x88(context20,key,0,key)")


with open("artifacts/node/115/hl-node", "rb") as f:
    assert digest(f.read()) == SHA
    print("RE-007 #3920 node115", SHA)
    elf = ELFFile(f)
    assert elf["e_machine"] == "EM_X86_64"

    def read(addr, n):
        f.seek(next(elf.address_offsets(addr, n)))
        return f.read(n)

    hdr = elf.get_section_by_name(".eh_frame_hdr")
    h, base_va = hdr.data(), hdr["sh_addr"]
    assert h[:4] == bytes([1, 27, 3, 59])
    entries = {base_va+a: base_va+b for a, b in
               struct.iter_unpack("<ii", h[12:12+8*signed(h, 8)])}

    def function(a, end):
        va = entries[a]
        size, cie, disp, extent = struct.unpack("<IIiI", read(va, 16))
        assert size >= 12 and cie and va+8+disp == a and extent == end-a
        return read(a, extent)

    windows = json.loads(Path("research/byte-windows/dex-registry-l1map-option-keys.json").read_text())["windows"]
    assert [w["start"] for w in windows] == [0x22b2750, 0x5acab10]
    for window in windows:
        collector(window)
    caller(0x2c37ee0, 0x2c38bbe, 0x60a78c, 0x2c38125, 0x2c38992, 0x22b2750,
           0x2c38220, 0x2c38263, 0x2c38290, 0x2a88380, 0x2a83ef0)
    caller(0x5589950, 0x558a5fb, 0x926bd0, 0x5589b93, 0x558a3c7, 0x5acab10,
           0x5589c90, 0x5589cd4, 0x5589cf8, 0x55883a0, 0x55806e0)
    caller(0x558a600, 0x558b2d3, 0x926bec, 0x558a843, 0x558b0a0, 0x5acab10,
           0x558a940, 0x558a984, 0x558a9ab, 0x5588670, 0x5580d10)
    print("rejected xor 1 -> xor 0 in 3/3 caller copies")

with tempfile.TemporaryDirectory(dir="work") as folder:
    candidate(Path(folder))
