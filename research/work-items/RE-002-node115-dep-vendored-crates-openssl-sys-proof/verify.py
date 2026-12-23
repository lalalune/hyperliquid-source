"""Static comparison of openssl-sys init and the node's inlined callers."""
import hashlib
import re
import struct
import sys
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("run without -O")

target = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(target.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(target.open("rb"))
obj = ELFFile(open(sys.argv[1], "rb"))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def read(addr, size):
    offset, = elf.address_offsets(addr, size)
    elf.stream.seek(offset)
    return elf.stream.read(size)


def decode(data, addr):
    ins = list(md.disasm(data, addr))
    assert sum(i.size for i in ins) == len(data)
    return ins


def rip(i):
    assert "rip" in i.op_str
    return i.address + i.size + i.disp


def body(addr):
    fde, cie = index[addr]
    length, back, delta, size = struct.unpack("<IIiI", read(fde, 16))
    assert length >= 12 and fde + 4 - back == cie and fde + 8 + delta == addr
    assert size == sizes[addr]
    return read(addr, size)


sizes = {0x475c2e0: 1297, 0x5bab600: 177, 0x5babc30: 394, 0x5babdc0: 219,
         0x5babea0: 381, 0x5bad490: 789, 0x5c87d50: 540, 0x5baec70: 43, 0x5baeca0: 43}
index = {}
with open("work/index/node-115-fde.tsv") as rows:
    next(rows)
    for row in rows:
        fields = row.split()
        addr = int(fields[0], 16)
        if addr in sizes:
            index[addr] = tuple(int(x, 16) for x in fields[4:6])

slots = {0x64bd1b8, 0x64bd1e8, 0x64bd1f0, 0x64df9f0, 0x64df830,
         0x64ec0e8, 0x64eb0d8, 0x64eb0e0}
rela = elf.get_section_by_name(".rela.dyn")
assert rela["sh_entsize"] == 24
rel = {slot: rela.get_relocation(n)
       for n, (slot, _, _) in enumerate(struct.iter_unpack("<QQq", rela.data())) if slot in slots}
providers = {a["vna_other"]: (v.name, a.name)
             for v, aux in elf.get_section_by_name(".gnu.version_r").iter_versions() for a in aux}


def imported(slot, name, provider):
    r = rel[slot]
    n = r["r_info_sym"]
    sym = elf.get_section_by_name(".dynsym").get_symbol(n)
    version = elf.get_section_by_name(".gnu.version").get_symbol(n)["ndx"]
    assert r["r_info_type"] == 6 and sym["st_shndx"] == "SHN_UNDEF" and sym.name == name
    assert providers[version] == (provider, "OPENSSL_3.0.0")
    print(hex(slot), name, version, *providers[version])


imported(0x64ec0e8, "OPENSSL_init_ssl", "libssl.so.3")
imported(0x64eb0d8, "X509_STORE_new", "libcrypto.so.3")
imported(0x64eb0e0, "SSL_CTX_set_cert_store", "libssl.so.3")
for slot, value in [(0x64bd1b8, 0x43b1a4), (0x64bd1e8, 0x5baeca0), (0x64bd1f0, 0x5baec70),
                    (0x64df9f0, 0x5c87d50), (0x64df830, 0x1680c10)]:
    assert rel[slot]["r_info_type"] == 8 and rel[slot]["r_addend"] == value
assert struct.unpack("<QIIQQQ", read(0x64bd1c0, 40)) == (60, 145, 14, 0, 8, 8)
assert read(0x43b1a4, 60) == b"/home/ubuntu/hl/code_Mainnet/z_vendor/openssl-sys/src/lib.rs"
assert read(0x64fdfb4, 4) == struct.pack("<I", 3)
print("0x43b1a4 +29 vendor path; 0x64bd1b8 lib.rs 145:14; state 0x64fdfb4 initial=3")

# Compare the two independently emitted callback sections after resolving
# their three PC-relative fields against the observed link layout.
init, = [s for s in obj.iter_sections() if s.name.startswith(".text.") and "7openssl4init17" in s.name]
flags = decode(init.data(), 0)[1]
assert (flags.mnemonic, flags.op_str) == ("mov", "qword ptr [rsp], 0x280000")
print("openssl-sys 0.9.109 init object", flags.mnemonic, flags.op_str)
seen = set()
for sec in obj.iter_sections():
    if not sec.name.startswith(".rela.text."):
        continue
    syms = obj.get_section(sec["sh_link"])
    rs = list(sec.iter_relocations())
    names = [syms.get_symbol(r["r_info_sym"]).name for r in rs]
    if "OPENSSL_init_ssl" not in names:
        continue
    assert names[0] == "OPENSSL_init_ssl" and "unwrap_failed" in names[2]
    assert [(r["r_offset"], r["r_info_type"], r["r_addend"]) for r in rs] == [
        (25, 9, -4), (33, 2, -4), (39, 9, -4)]
    start = 0x5baeca0 if "vtable" in sec.name else 0x5baec70
    assert start not in seen
    seen.add(start)
    buf = bytearray(obj.get_section(sec["sh_info"]).data())
    for r, dest in zip(rs, (0x64ec0e8, 0x64bd1f8, 0x64df830)):
        off = r["r_offset"]
        struct.pack_into("<i", buf, off, dest - start - off - 4)
    assert buf == body(start)
    print(hex(start), "layout-resolved match", len(buf), hashlib.sha256(buf).hexdigest())
assert seen == {0x5baeca0, 0x5baec70}

helper = {i.address: i for i in decode(body(0x5c87d50), 0x5c87d50)}
for addr, expected in [(0x5c87d61, "mov qword ptr [rbp - 0x50], rcx"),
                       (0x5c87d65, "mov qword ptr [rbp - 0x48], rdx"),
                       (0x5c87e3c, "mov rdi, qword ptr [rbp - 0x48]"),
                       (0x5c87e40, "mov rax, qword ptr [rbp - 0x50]"),
                       (0x5c87e44, "call qword ptr [rax + 0x20]")]:
    assert helper[addr].mnemonic + " " + helper[addr].op_str == expected
print("0x5c87d50 dispatch 0x5c87e44 +32 -> 0x5baec70")


def caller(base, data):
    ins = decode(data, base)
    by_va = {i.address: j for j, i in enumerate(ins)}
    j, = [j for j, i in enumerate(ins) if i.mnemonic == "mov" and i.op_str.endswith(", 0x280000")]
    store, load, test, branch, resume = ins[j:j+5]
    assert store.op_str.startswith("qword ptr [rsp + ")
    assert load.mnemonic == "mov" and load.op_str.startswith("eax, ") and rip(load) == 0x64fdfb4
    assert test.mnemonic == "test" and test.op_str == "eax, eax" and branch.mnemonic == "jne"
    k = by_va[branch.operands[0].imm]
    a, b, c, d, state, table, loc, arg = ins[k:k+8]
    assert [i.mnemonic for i in ins[k:k+7]] == ["lea", "mov", "lea", "mov", "lea", "lea", "lea"]
    assert a.op_str == "rax, " + store.op_str[10:].split(",")[0]
    assert b.op_str.startswith("qword ptr [rsp + ")
    assert b.op_str.endswith(", rax") and c.op_str == "rax, " + b.op_str[10:-5]
    assert d.op_str.endswith(", rax") and d.op_str.startswith("qword ptr [rsp")
    assert (arg.mnemonic, arg.op_str) == (("mov", "rdx, rsp") if d.op_str == "qword ptr [rsp], rax"
                                         else ("lea", "rdx, " + d.op_str[10:-5]))
    assert [rip(i) for i in (state, table, loc)] == [0x64fdfb4, 0x64bd1d0, 0x64bd1b8]
    assert table.op_str.startswith("rcx, ") and loc.op_str.startswith("r8, ")
    n = k + 8
    saved = state.op_str.startswith("rax, ")
    if saved:
        assert [(i.mnemonic, i.op_str) for i in ins[n:n+2]] == [("mov", "r14, rdi"), ("mov", "rdi, rax")]
        n += 2
    else:
        assert state.op_str.startswith("rdi, ")
    zero, call = ins[n:n+2]
    assert zero.mnemonic == "xor" and zero.op_str == "esi, esi"
    assert call.mnemonic == "call" and rip(call) == 0x64df9f0
    if saved:
        assert (ins[n+2].mnemonic, ins[n+2].op_str) == ("mov", "rdi, r14")
    jump = ins[n+2+saved]
    assert jump.mnemonic == "jmp" and jump.operands[0].imm == resume.address
    if base == 0x475c2e0:
        assert [(i.mnemonic, i.op_str) for i in ins[j-2:j]] == [
            ("cmp", "byte ptr [r13 + 0x43], 0"), ("je", "0x475c41d")]
        assert resume.mnemonic == "call" and ins[by_va[0x475c417]].mnemonic == "call"
        assert resume.address == 0x475c3eb and rip(resume) == 0x64eb0d8
        assert rip(ins[by_va[0x475c417]]) == 0x64eb0e0
    print("fde/store/slow/table/call/rejoin", *(hex(i) for i in
          [base, store.address, a.address, table.address, call.address, resume.address]))
    return table.address


sites = {caller(base, body(base)) for base in sizes if base < 0x5baec70}
text = elf.get_section_by_name(".text")
code = text.data()
assert sites == {text["sh_addr"] + m.start() for m in re.finditer(rb"\x48\x8d\x0d", code)
                 if text["sh_addr"] + m.end() + 4 + struct.unpack_from("<i", code, m.end())[0] == 0x64bd1d0}
for addr, mask in [(0x475c3db, 8), (0x475c799, 8), (0x475c7b0, 1)]:
    corrupt = bytearray(body(0x475c2e0))
    corrupt[addr - 0x475c2e0] ^= mask
    try:
        caller(0x475c2e0, corrupt)
    except (AssertionError, ValueError):
        print("rejected in-memory corruption", hex(addr), "xor", hex(mask))
    else:
        raise RuntimeError("accepted corruption")
