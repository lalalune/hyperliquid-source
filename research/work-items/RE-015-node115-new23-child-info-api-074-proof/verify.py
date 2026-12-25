#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline query -> projection ABI test. All target addresses are ELF VAs."""
import hashlib
import re
import struct
import subprocess
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
from capstone.x86 import X86_OP_IMM
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
packet = Path(__file__).resolve().parent
build = Path("work/074-build")
node = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(node).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("python3 research/work-items/RE-015-node115-new23-child-info-api-074-proof/verify.py")
print("node115", digest)
Q, V, M = 0x297c430, 0x2f138f0, 0x2eec2d0
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def word(data, at):
    return struct.unpack_from("<i", data, at)[0]


def sections(elf, name):
    rel = elf.get_section_by_name(".rela" + name)
    syms = elf.get_section(rel["sh_link"])
    for r in rel.iter_relocations():
        s = syms.get_symbol(r["r_info_sym"])
        label = s.name or elf.get_section(s["st_shndx"]).name
        yield r["r_offset"], r["r_info_type"], label, r["r_addend"]


def symbol(pattern, regex):
    found = []
    for path in sorted(build.glob(pattern)):
        with path.open("rb") as f:
            elf = ELFFile(f)
            for s in elf.get_section_by_name(".symtab").iter_symbols():
                if not s["st_size"] or not re.search(regex, s.name):
                    continue
                name = ".text." + s.name
                body = elf.get_section_by_name(name).data()
                assert len(body) == s["st_size"] and s["st_value"] == 0
                lsda = elf.get_section_by_name(".gcc_except_table." + s.name).data()
                eh = elf.get_section_by_name(".eh_frame").data()
                refs = {at: label for at, k, label, a in sections(elf, ".eh_frame")
                        if k == 2 and a == 0}
                start, = [at for at, label in refs.items() if label == name]
                assert refs[start+9] == ".gcc_except_table." + s.name
                assert word(eh, start+4) == len(body)
                cfi = eh[start+13:start-4+word(eh, start-8)].rstrip(b"\0")
                found.append((s.name, body, list(sections(elf, name)), lsda, cfi))
    result, = found
    return result


def frame(start, fde):
    cie = fde+4-word(node, fde+4)
    assert node[cie+8:cie+14] == b"\x01zPLR\0" and node[cie+23:cie+25] == b"\x1b\x1b"
    assert fde+8+word(node, fde+8) == start and node[fde+16] == 4
    length = word(node, fde+12)
    lsda = fde+17+word(node, fde+17)
    cfi = node[fde+21:fde+4+word(node, fde)].rstrip(b"\0")
    body = node[start-4096:start-4096+length]
    ins = {i.address: i for i in md.disasm(body, start)}
    assert sum(i.size for i in ins.values()) == length
    for i in ins.values():
        if i.group(CS_GRP_JUMP):
            assert i.operands[0].type == X86_OP_IMM and i.operands[0].imm in ins
    return body, ins, lsda, cfi


def cleanup(table, pc):
    assert table[:3] == b"\xff\xff\x01" and table[3] == len(table)-4
    it = iter(table[4:])

    def uleb():
        value = shift = 0
        while True:
            n = next(it)
            value |= (n & 127) << shift
            if n < 128:
                return value
            shift += 7

    while True:
        start, size, pad, action = [uleb() for _ in range(4)]
        if start <= pc < start+size:
            assert action == 0 and pad
            return pad


def got(ins):
    assert ins.bytes[:2] == b"\xff\x15"
    return ins.address + ins.size + ins.disp


def verify_edge(q, view, slot, entries):
    off, kind, name, add = q[2][2]
    assert name == view[0] and kind == 9 and add == -4
    assert slot + add - (Q+off) == word(query[0], off)
    assert entries[slot] == V


def compare(label, obj, start, target):
    name, raw, rel, table, cfi = obj
    actual, ins, lsda, program = target
    assert len(raw) == len(actual) and len(rel) == 7
    assert cfi == program and table == node[lsda:lsda+len(table)]
    print(label, name, raw.hex())
    mask = set()
    for off, k, sym, a in rel:
        assert k in (4, 9) and a == -4 and raw[off:off+4] == bytes(4)
        mask.update(range(off, off+4))
        call = ins[start+off-(2 if k == 9 else 1)]
        assert call.mnemonic == "call"
        addr = got(call) if k == 9 else call.operands[0].imm
        print("RELA", off, k, sym, a, "target", hex(addr), actual[off:off+4].hex())
    diff = {i for i, (x, y) in enumerate(zip(raw, actual)) if x != y}
    assert diff == mask
    print("raw", len(raw)-len(diff), "/", len(raw), "different", len(diff),
          "outside_RELA", len(diff-mask), "LSDA", table.hex(), "CFI", cfi.hex())


query = frame(Q, 0x115e7fc)
view = frame(V, 0x11bfacc)
meta = frame(M, 0x11bcf48)
slot, = {got(meta[1][pc]) for pc in (0x2eec36d, 0x2eec7b8)}
with open("artifacts/node/115/hl-node", "rb") as f:
    elf = ELFFile(f)
    text = elf.get_section_by_name(".text")
    assert text["sh_addr"]-text["sh_offset"] == 4096
    rela = elf.get_section_by_name(".rela.dyn").data()
    relative = {p: s for p, k, s in struct.iter_unpack("<QQq", rela) if k == 8}
assert relative[slot] == V
assert got(query[1][0x297c489]) == slot-8 and relative[slot-8] == 0x3c43150
print("meta peers 2eec36d 2eec7b8", hex(slot), "=>", hex(relative[slot]))
subprocess.run(["bash", str(packet/"build.sh")], check=True)
q = symbol("join/full/*state*.rcgu.o", "5state12margin_table$")
v = symbol("join/full/*projection*.rcgu.o", "MarginTableInfo.*4From.*Resolved")
child = symbol("release/deps/recon-*info_margin_table*.rcgu.o", "MarginTableInfo.*4From.*MarginTableRef")
short = symbol("join/prefix/*state*.rcgu.o", "5state12margin_table$")
compare("query", q, Q, query)
compare("projection", v, V, view)
assert child[1] == v[1] and child[3:] == v[3:]
assert [(o,k,a) for o,k,s,a in child[2]] == [(o,k,a) for o,k,s,a in v[2]]
print("child", child[0], "identical text/CFI/LSDA and relocation geometry")
print("child RELA", child[2])
for at in (0x64e6a68, slot-8, slot, 0x64df480, 0x64df498, 0x64df4a0):
    print("RELATIVE", hex(at), hex(relative[at]))
for start, end in [(0x297c47f, 0x297c4a6), (0x2eec33a, 0x2eec373),
                   (0x2eec787, 0x2eec7be)]:
    print("producer", hex(start), node[start-4096:end-4096].hex())
assert query[1][0x297c47f].op_str == "rdi, [rsp + 0xe0]"
assert query[1][0x297c498].op_str == "rsi, [rsp + 0xe0]"
assert view[1][0x2f13a0f].operands[0].imm == 0x2ee67a0
verify_edge(q, v, slot, relative)
for obj, target, base, site, pad in [(q, query, Q, 0x297c4a0, 0x297c63e),
                                     (v, view, V, 0x2f13a0f, 0x2f13a51)]:
    ins = target[1]
    assert base+cleanup(obj[3], site-base+ins[site].size-1) == pad
    tail = [i for pc, i in ins.items() if pc >= pad]
    assert [i.mnemonic for i in tail] == "mov test je mov mov xor call mov call".split()
    assert tail[2].operands[0].imm == tail[7].address
    assert relative[got(tail[6])] == 0x635de30 and tail[8].operands[0].imm == 0x63f0a50
    print("unwind", hex(site), hex(pad), " ".join(i.bytes.hex() for i in tail))
assert len(short[1]) == 588 and short[2][2][2] == child[0]
print("prefix_only", len(short[1]), short[1].hex(), short[2])
# Feed a damaged copy of the real RELATIVE record through the same decoder.
bad = bytearray(rela)
pos, = [n for n in range(0, len(bad), 24) if struct.unpack_from("<Q", bad, n)[0] == slot]
struct.pack_into("<q", bad, pos+16, relative[slot-8])
corrupt = {p: s for p, k, s in struct.iter_unpack("<QQq", bad) if k == 8}
for label, badslot, entries in [("resolver-slot", slot-8, relative),
                                ("swapped-RELA-addend", slot, corrupt)]:
    try:
        verify_edge(q, v, badslot, entries)
    except AssertionError:
        print("rejected", label, hex(badslot), hex(entries[badslot]))
    else:
        raise RuntimeError(label)
