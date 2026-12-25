"""Run at repository root with python3. No captured code is executed."""
import csv
import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
packet = Path(__file__).parent
target = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(target).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
rust = ["rustc", "+1.95.0"]
print(subprocess.check_output(rust + ["-V"], text=True).strip())
with tempfile.TemporaryDirectory(dir="work") as tmp:
    obj, test = Path(tmp)/"probe.o", Path(tmp)/"test"
    args = rust + ["--edition=2021", str(packet/"probe.rs")]
    subprocess.run(args + ["--test", "-Adead_code", "-o", test], check=True)
    tests = subprocess.check_output([test, "--test-threads=1"], text=True)
    print(*[s for s in tests.splitlines() if s.endswith(" ... ok")], sep="\n")
    subprocess.run(args + ["--crate-type=lib", "-O", "--emit=obj", "-o", obj], check=True)
    with obj.open("rb") as f:
        elf = ELFFile(f)
        sections = list(elf.iter_sections())
        def unique(fragment):
            i, = [i for i, s in enumerate(sections) if s.name.startswith(".text.")
                  and fragment in s.name]
            return i

        def relocs(i):
            sec, = [s for s in sections if s["sh_type"] == "SHT_RELA" and s["sh_info"] == i]
            symtab = sections[sec["sh_link"]]
            for r in sec.iter_relocations():
                sym = symtab.get_symbol(r["r_info_sym"])
                yield (r["r_offset"], r["r_info_type"], r["r_addend"] + sym["st_value"],
                       sym["st_shndx"], sym.name)

        method = unique("9write_fmt")
        raw = sections[method].data()
        pc, got = relocs(method)
        assert pc[:3] == (9, 2, -4) and got[:4] == (15, 9, -4, "SHN_UNDEF")
        assert got[4].endswith("4core3fmt5write")
        vt = pc[3]
        header = struct.pack("<QQQ", 0, 16, 8)
        assert sections[vt].data() == header + bytes(24)
        slots = [unique("9write_str"), unique("10write_char"), method]
        assert "LimitedWriter" in sections[slots[0]].name
        assert [x[:4] for x in relocs(vt)] == [(24+8*i, 1, 0, s) for i,s in enumerate(slots)]
        assert any(r[3] == vt for r in relocs(unique(".display")))
        print("write_fmt", raw.hex(), "PC32 +9 table -4, GOTPCREL +15", got[4], "-4")
        print("table", sections[vt].data().hex(), "R_X86_64_64 +24/+32/+40 str/char/fmt")
        print("object sizes str/char/fmt", *[len(sections[i].data()) for i in slots])

with open("artifacts/node/115/hl-node", "rb") as f:
    elf = ELFFile(f)
    assert elf["e_machine"] == "EM_X86_64"
    spans = [(s["sh_addr"], s["sh_size"], s["sh_offset"]) for s in elf.iter_sections()
             if s.name in (".text", ".rodata", ".data.rel.ro", ".eh_frame")]
    rela = elf.get_section_by_name(".rela.dyn").data()

def read(va, n):
    off, = [pos+va-base for base,size,pos in spans if base <= va and va+n <= base+size]
    return target[off:off+n]

with open("work/index/node-115-fde.tsv") as f:
    index = {int(r["start_va"],16): r for r in csv.DictReader(f, delimiter="\t")}

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True

def body(start):
    row = index[start]
    p = int(row["fde_va"],16)
    size, back, delta, n = struct.unpack("<IIiI", read(p,16))
    cie = p+4-back
    assert cie == int(row["cie_va"],16) and size >= 12
    c = read(cie,26)
    assert c[4:8] == bytes(4) and ((c[8:12] == b"\1zR\0" and c[16] == 27)
                                  or (c[8:14] == b"\1zPLR\0" and c[24] == 27))
    assert p+8+delta == start and start+n == int(row["end_va"],16)
    ins = {i.address:i for i in md.disasm(read(start,n),start)}
    assert sum(i.size for i in ins.values()) == n
    for i in ins.values():
        if i.mnemonic.startswith("j") and i.operands[0].type == cs.x86.X86_OP_IMM:
            assert i.operands[0].imm in ins
    return ins

def ref(i):
    mem, = [op.mem for op in i.operands if op.type == cs.x86.X86_OP_MEM]
    assert mem.base == cs.x86.X86_REG_RIP
    return i.address+i.size+mem.disp

R = {k:v for k,t,v in struct.iter_unpack("<QQq",rela) if t == 8}
caller = body(0x175d250)
assert caller[0x175d26a].operands[0].imm == 0x16e5ba0
for gate, site in [(0x175d27c,0x175d2f6),(0x175d3ff,0x175d479)]:
    assert caller[gate].mnemonic == "je" and caller[gate].operands[0].imm == site+6
    assert caller[gate-5].op_str == "qword ptr [rbx + 0x50], 0"
    assert all(i.mnemonic in ("mov","lea") for a,i in caller.items() if gate<a<site)
    assert ref(caller[site-68]) == 0x443c67
    assert read(0x443c67,43) == b"\x28Last load of FileModTimeTracker failed: \xc0\0"
    assert ref(caller[site-36]) == 0x16e4190
    assert caller[site-29].op_str == "qword ptr [rsp + 0x30], rax"
    assert caller[site-5].op_str == "rdx, [rsp + 0x28]"
    assert read(ref(caller[site-24]),2) == b"\xc0\0"
    loc = ref(caller[site-17])
    assert read(R[loc],33) == b"base/src/file_mod_time_tracker.rs"
    assert struct.unpack("<QII",read(loc+8,16)) == (33,62,13)
    assert caller[site].mnemonic == "call" and R[ref(caller[site])] == 0x150b310
    print(hex(site), "tracker 62:13 -> sink 0x150b310 callback 0x16e4190")

wrapper = body(0x16e4190)
assert wrapper[0x16e4194].op_str == "qword ptr [rsp + 8], rsi"
assert wrapper[0x16e41c1].op_str == "rdi, [rsp + 8]"
assert wrapper[0x16e41b3].op_str.startswith("rsi, ")
assert wrapper[0x16e41cb].mnemonic == "call"
assert wrapper[0x16e41d7].mnemonic == "jne"
assert wrapper[0x16e41d9].op_str == "qword ptr [rsp + 0x10], 0"
assert wrapper[0x16e41df].mnemonic == "je"
assert wrapper[0x16e4200].op_str == "qword ptr [rax + 0x18]"
assert wrapper[0x16e4199].op_str == "qword ptr [rsp + 0x10], 0x2710"
assert wrapper[0x16e41d7].operands[0].imm == 0x16e4203
assert wrapper[0x16e41df].operands[0].imm == 0x16e41e8
assert read(ref(wrapper[0x16e41f4]),5) == b"[...]"
table = ref(wrapper[0x16e41b3])
write = ref(wrapper[0x16e41cb])
assert write == ref(body(0x1688720)[0x1688731]) == ref(body(0x14ce760)[0x14ce79b])
assert R[write] == 0x1680500 and R[ref(wrapper[0x16e41a7])] == 0x1688720
assert table == 0x640afa8 and read(table,24) == header
string, char, fmt = [R[table+i] for i in (24,32,40)]
assert (string,char,fmt) == (0x14cd3b0,0x16d9690,0x16d97d0)
assert read(char,251) == read(0x14c3e40,251)
body(char)
writer = body(string)
for offset, op in [(0,"mov rcx, qword ptr [rdi + 8]"),
                   (7,"je 0x14cd3df"),(9,"mov rax, rcx"),(12,"sub rax, rdx"),
                   (0x11,"xor eax, eax"),(0xf,"jae 0x14cd3e5"),(0x20,"cmp byte ptr [rsi + rcx], 0xbf"),
                   (0x24,"jg 0x14cd3e2"),(0x26,"dec rcx"),(0x29,"jne 0x14cd3d0"),
                   (0x32,"mov rdx, rcx"),(0x35,"mov qword ptr [rdi + 8], rax"),
                   (0x47,"jmp rax")]:
    i = writer[string+offset]
    assert i.mnemonic+" "+i.op_str == op, i.op_str
print("table",hex(table),"methods",*[hex(v) for v in (string,char,fmt)],"write GOT",hex(write))

# Predict both destinations before decoding the measured method.
instructions = list(body(fmt).values())
assert [i.mnemonic for i in instructions] == ["mov", "mov", "lea", "jmp"]
assert [i.op_str for i in instructions[:2]] == ["rcx, rdx", "rdx, rsi"]
assert instructions[2].op_str.startswith("rsi, ")
assert [ref(i) for i in instructions[2:]] == [table, write]
measured = read(fmt,19)
assert int(index[fmt]["size"]) == len(raw) == 19
assert hashlib.sha256(raw).hexdigest() == "a517a2847d9b2d37c11f6af80ad29ca9608b3346c110e5c70a4c68c257f13a98"
diff = [i for i in range(19) if raw[i] != measured[i]]
assert diff == [9,10,11,12,15,16,17,18]
print("target",measured.hex(),"raw 11/19 differences",diff)

def verify_method(code, links):
    if links[table+40] != fmt:
        raise ValueError("wrong vtable slot")
    for offset, kind, addend, _, _ in (pc,got):
        destination = table if kind == 2 else write
        expected = destination + addend - (fmt + offset)
        if struct.unpack_from("<i", code, offset)[0] != expected:
            raise ValueError("wrong PC32" if kind == 2 else "wrong GOTPCREL")
    if any(x != y for i,(x,y) in enumerate(zip(raw,code)) if i not in diff):
        raise ValueError("instruction mismatch")

verify_method(measured,R)
print("11 fixed + 8 predicted field bytes agree, complete 19/19")
siblings = sorted(k-24 for k,v in R.items() if v == string and read(k-24,24) == header)
assert len(siblings) == 6
print("same write_str tables",*[hex(s) for s in siblings])
for s in siblings:
    if s == table:
        continue
    other = R[s+40]
    assert other != fmt and ref(body(other)[other+6]) == s
    # Substitute the other actual RELATIVE addend, leaving the code intact.
    try:
        verify_method(measured,{**R,table+40:other})
    except ValueError as e:
        assert str(e) == "wrong vtable slot"
    else:
        raise AssertionError("accepted sibling table entry")
for i in range(19):
    corrupt = bytearray(measured)
    corrupt[i] ^= 1
    try:
        verify_method(corrupt,R)
    except ValueError as e:
        expected = "wrong PC32" if 9 <= i < 13 else "wrong GOTPCREL" if i >= 15 else "instruction mismatch"
        assert str(e) == expected
    else:
        raise AssertionError("accepted corrupt method")
print("rejected 5 sibling substitutions and 19 individual byte corruptions")
