"""Offline RE-007 #3916. Predict release relocations from disjoint FDEs."""
import hashlib
import io
import os
from pathlib import Path
import platform
import struct
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("Run without -O")
os.chdir(Path(__file__).resolve().parents[3])
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SRC = Path("src/node115-risk-spot-hold-release")
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def build():
    assert platform.system() == "Linux" and platform.machine() == "x86_64"
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
          "capstone", cs.__version__, "pyelftools", elftools.__version__)
    for path in ("Cargo.toml", "Cargo.lock", "src/main.rs", "ext/Cargo.toml", "ext/src/lib.rs"):
        print(path, hashlib.sha256((SRC / path).read_bytes()).hexdigest())
    with tempfile.TemporaryDirectory(dir=Path("work").resolve()) as out:
        subprocess.run(["cargo", "+1.95.0", "rustc", "-j2", "--offline", "--locked",
                        "--release", "--bin", "spot_release", "--target-dir", out,
                        "-q", "--", "--emit=obj"], cwd=SRC, check=True)
        obj, = (Path(out) / "release/deps").glob("spot_release-*.o")
        return obj.read_bytes()


def object_rows(blob):
    obj = ELFFile(io.BytesIO(blob))
    assert obj["e_machine"] == "EM_X86_64" and obj["e_type"] == "ET_REL"
    section, = (s for s in obj.iter_sections()
                if s.name.startswith(".rela.text.") and "17spot_hold_release17h" in s.name)
    symtab = obj.get_section(section["sh_link"])
    body = obj.get_section(section["sh_info"]).data()
    rows = []
    for r in section.iter_relocations():
        sym = symtab.get_symbol(r["r_info_sym"])
        name = sym.name or obj.get_section(sym["st_shndx"]).name
        rows.append((r["r_offset"], r["r_info_type"], r["r_addend"], name))
    loc, = (name for _, kind, _, name in rows if kind == 2)
    data = obj.get_section_by_name(loc).data()
    pointer, = obj.get_section_by_name(".rela" + loc).iter_relocations()
    assert (pointer["r_offset"], pointer["r_info_type"]) == (0, 1)
    strings = obj.get_section(symtab.get_symbol(pointer["r_info_sym"])["st_shndx"])
    start = pointer["r_addend"]
    length, line, col = struct.unpack_from("<QII", data, 8)
    site = (strings.data()[start:start+length], line, col)
    return body, rows, site, section["sh_offset"]


def decode(start, data):
    code = {i.address: i for i in md.disasm(data, start)}
    assert sum(i.size for i in code.values()) == len(data)
    for i in code.values():
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in code
    return code


def rip(i):
    assert i.operands[-1].mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + i.disp


def calls(code):
    return [i.operands[0].imm for i in code.values()
            if i.mnemonic == "call" and i.operands[0].type == cs.CS_OP_IMM]


def check_rows(rows, binding):
    assert len(rows) == len(binding)
    for (_, kind, addend, name), (key, expected, _) in zip(rows, binding):
        assert key in name and (kind, addend) == (expected, -4), "relocation binding"


def verify(blob, f):
    assert hashlib.file_digest(f, "sha256").hexdigest() == SHA
    print("Linux x86-64 #115", SHA)
    elf = ELFFile(f)
    dwarf = elf.get_dwarf_info()
    eh = dwarf.eh_frame_sec
    frames = CallFrameInfo(eh.stream, eh.size, eh.address, dwarf.structs, for_eh_frame=True)
    index = {}
    with open("work/index/node-115-fde.tsv") as table:
        next(table)
        for line in table:
            a, b, _, _, va, *_ = line.split()
            index[int(a, 16)] = (int(b, 16), int(va, 16))

    def read(addr, n):
        f.seek(next(elf.address_offsets(addr, n)))
        return f.read(n)

    def window(addr):
        end, va = index[addr]
        frame = frames._parse_entry_at(va - eh.address)
        assert (frame["initial_location"], frame["address_range"]) == (addr, end-addr)
        data = read(addr, end-addr)
        print(f"FDE {va:#x} [{addr:#x},{end:#x})", hashlib.sha256(data).hexdigest())
        return data

    def code_at(addr):
        return decode(addr, window(addr))

    rel = {a: v for a, info, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
           if info == 8}
    peer = code_at(0x3bfa910)
    reserve = code_at(0x3c0de20)
    unlink = code_at(0x58e1400)
    base = rel[rip(unlink[0x58e1dda])]
    assert base == 0x3c0daf0
    # Source order of the six direct calls, independently selected on the peer.
    direct = [i for i in peer.values() if i.mnemonic == "call" and
              i.operands[0].type == cs.CS_OP_IMM and i.address <= 0x3bfaa4a]
    assert len(direct) == 6
    for i in direct:
        print(f"peer {i.address:#x} -> {i.operands[0].imm:#x}")
        window(i.operands[0].imm)
    assert peer[0x3bfaa10].op_str == "rax, qword ptr [rbx + 8]"
    assert peer[0x3bfaa14].mnemonic == "sub" and peer[0x3bfaa17].mnemonic == "jae"
    assert peer[0x3bfaa22].op_str == "edi, edi"
    location = rip(peer[0x3bfaa19])
    report = rip(peer[0x3bfaa24])
    convert = rip(reserve[0x3c0de53])
    assert reserve[0x3c0de4d].op_str == "ecx, 1"
    assert reserve[0x3c0de59].op_str == "dword ptr [rsp + 8], 1"
    assert reserve[0x3c0de5e].operands[0].imm == 0x3c0de84
    for slot in (convert, report, location):
        assert [k for k, v in rel.items() if v == rel[slot]] == [slot]
        print(f"unique RELATIVE {slot:#x} -> {rel[slot]:#x}")
    amount = code_at(rel[convert])
    event = code_at(rel[report])
    assert amount[0x3c479e1].op_str == "r9" and amount[0x3c47a29].op_str == "rax, r9"
    assert event[0x4524e7e].op_str == "xmm0, xmmword ptr [rsi]"
    assert event[0x4524e81].op_str == "eax, dword ptr [rsi + 0x10]"
    assert event[0x4524e84].op_str == "xmmword ptr [rsp + 8], xmm0"
    assert event[0x4524e89].op_str == "dword ptr [rsp + 0x18], eax"
    assert event[0x4524e9d].op_str == "rcx, [rsp + 8]"
    assert event[0x4524e8d].op_str == "edx, dil"
    assert rip(event[0x4524e91]) == 0x64fdb08 and event[0x4524ea2].operands[0].imm == 0x3cded00
    n, line, col = struct.unpack("<QII", read(location+8, 16))
    target_site = (read(rel[location], n), line, col)
    assert target_site == (b"l1/src/qtys/impl_wei.rs", 6, 1)
    body, rows, site, table = object_rows(blob)
    print("object caller", site, "target caller", target_site)
    assert site == (b"src/main.rs", 103, 9) and site != target_site
    print("object Location +0 R_X86_64_64 path, size/line/column", site[0].hex(), len(site[0]), *site[1:])
    keys = ("4hash17h", "4find17h", "5entry18Entry", "13balance_entry", "12BalanceEntry", "7Tracker")
    binding = [("3ext14spot_token_wei", 9, convert)]
    binding.extend((key, 4, i.operands[0].imm) for key, i in zip(keys, direct))
    binding.extend([(".data.rel.ro.", 2, location), ("3ext6report", 9, report)])
    check_rows(rows, binding)
    print("ET_REL hex", body.hex())
    predicted = {}
    for (off, kind, addend, name), (_, _, addr) in zip(rows, binding):
        field = struct.pack("<i", addr + addend - (base + off))
        print(f"+{off:#05x} type={kind} A={addend} {name} S={addr:#x} predicted={field.hex()}")
        predicted.update(enumerate(field, off))

    # Only now read the tested body. Compare fields without changing either input.
    target = window(base)
    code = decode(base, target)
    assert len(body) == len(target) == 317 and len(predicted) == 36
    assert calls(code) == [i.operands[0].imm for i in direct]
    assert code[0x3c0db08].op_str == "cl, 1" and code[0x3c0db1e].operands[0].imm == 0x3c0dc1e
    assert code[0x3c0dc06].mnemonic == "jae" and code[0x3c0dc06].operands[0].imm == 0x3c0dc19
    assert code[0x3c0dc03].op_str == "rbx, rbp"
    assert code[0x3c0dc0f].op_str == "ebx, ebx"
    assert code[0x3c0dc11].op_str == "edi, edi"
    assert code[0x3c0dc19].op_str == "qword ptr [r12 + 8], rbx"
    diff = [i for i, v in enumerate(target) if body[i] != v]
    misses = [i for i, v in enumerate(target) if predicted.get(i, body[i]) != v]
    print("target minus ET_REL offsets", " ".join(f"{i:x}" for i in diff))
    print("raw differences", len(diff), "outside fields", len(set(diff)-predicted.keys()),
          "prediction misses", misses)
    assert len(diff) == 31 and not misses
    # Corrupt the real ELF relocation metadata only. Exchange two valid GOT symbols.
    bad = bytearray(blob)
    x, y = table+12, table+8*24+12
    bad[x:x+4], bad[y:y+4] = bad[y:y+4], bad[x:x+4]
    altered, swapped, _, _ = object_rows(bad)
    assert altered == body and swapped[0][-1] == rows[-1][-1]
    try:
        check_rows(swapped, binding)
    except AssertionError as error:
        assert str(error) == "relocation binding"
        print("REJECT swapped ext GOT symbols with identical .text")
    else:
        raise AssertionError("accepted swapped ext symbols")


if __name__ == "__main__":
    with open("artifacts/node/115/hl-node", "rb") as node:
        verify(build(), node)
