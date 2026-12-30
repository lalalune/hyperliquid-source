# SPDX-License-Identifier: MIT
"""Static #115 BolePool call prediction using the archived Rust STT_FUNC."""
import json
import sys
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, pack, unpack
import capstone as cs
from capstone.x86 import X86_REG_RIP
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("requires assertions")
root = Path("research/work-items")
src = root / "RE-008-alt-exchange-book-rmp"
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
parents = (0x1b1c130, 0x3309630, 0x495bae0)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def sha(data):
    return sha256(data).hexdigest()


def read(va, size):
    f.seek(next(elf.address_offsets(va, size)))
    data = f.read(size)
    assert len(data) == size
    return data


def frame(va, expected):
    pos = index[va]
    length, back, rel, size = unpack("<IIiI", read(pos, 16))
    cie = pos + 4 - back
    assert length >= 12 and read(cie + 4, 4) == bytes(4)
    assert (read(cie + 8, 4) == b"\1zR\0" and read(cie + 16, 1) == b"\x1b"
            or read(cie + 8, 6) == b"\1zPLR\0" and read(cie + 24, 1) == b"\x1b")
    assert pos + 8 + rel == va and size == expected
    data = read(va, size)
    print("FDE", hex(pos), hex(va), hex(va + size), sha(data))
    return data


def decode(data, va):
    code = {i.address - va: i for i in md.disasm(data, va)}
    assert sum(i.size for i in code.values()) == len(data)
    return code


def show(i):
    print(hex(i.address), i.bytes.hex(), i.mnemonic, *([i.op_str] if i.op_str else []))


def rip(i):
    m = i.operands[1].mem
    assert m.base == X86_REG_RIP
    return i.address + i.size + m.disp


def edge(code, offset):
    i = code[offset]
    assert i.mnemonic == "call" and i.bytes[0] == 0xe8
    dest = i.operands[0].imm
    assert [k for k, j in code.items() if j.mnemonic == "call"
            and j.bytes[0] == 0xe8 and j.operands[0].imm == dest] == [offset]
    show(i)
    return dest


def lanes(code, offset, inputs, output):
    for src_off, delta, reg, width in zip(inputs, (0, 8, 12, 20),
                                          ("rax", "eax", "rax", "eax"), (8, 4, 8, 4)):
        for n, disp in enumerate((src_off, output + delta)):
            i = code[offset]
            assert i.mnemonic == "mov" and i.reg_name(i.operands[n].reg) == reg
            mem = i.operands[1 - n]
            assert (i.reg_name(mem.mem.base), mem.mem.index, mem.mem.disp, mem.size) == (
                "rsp", 0, disp, width)
            show(i)
            offset += i.size


def parent(va):
    c = decode(frame(va, 16670), va)
    table = rip(c[0x2f9])
    slot = read(table + 16 * 4, 4)
    for adjacent in (15, 17):
        assert table + unpack("<i", read(table + adjacent * 4, 4))[0] != va + 0x461
    assert table + unpack("<i", slot)[0] == va + 0x461
    assert c[0x469].mnemonic == "jne" and c[0x469].operands[0].imm == va + 0x2eb4
    assert read(rip(c[0x2eb4]), 4) == b"uobc"
    print("uobc", hex(table), slot.hex(), hex(rip(c[0x2eb4])))
    decoder = edge(c, 0x47c)
    helper = edge(c, 0x2bc3)
    for lo, hi in [(0x461, 0x47c), (0x481, 0x493), (0x2116, 0x2143),
                   (0x2bb6, 0x2bc3), (0x2bc8, 0x2c25)]:
        for k, i in c.items():
            if lo <= k < hi:
                show(i)
    assert c[0x211e].mnemonic == "jne" and c[0x211e].operands[0].imm == va + 0x2143
    assert c[0x2120].operands[1].imm == c[0x2c16].operands[1].imm == 0xf6401a
    assert c[0x2c08].op_str == "ecx, dword ptr [rsp + 0x94]"
    assert c[0x2c0f].op_str == "dword ptr [rsp + 0x380], ecx"
    staged = (0x408, 0x2f0, 0x410, 0x3fc)
    # Scatter the map result, then gather the two successful layouts.
    off = 0x493
    for d, s in zip((0, 8, 12, 20), staged):
        i = c[off]
        j = c[off + i.size]
        assert i.mnemonic == j.mnemonic == "mov"
        assert i.operands[0].reg == j.operands[1].reg
        for op, disp in [(i.operands[1], 0x118 + d), (j.operands[0], s)]:
            assert i.reg_name(op.mem.base) == "rsp" and not op.mem.index
            assert op.mem.disp == disp and op.size == (8 if d in (0, 12) else 4)
        show(i)
        show(j)
        off += i.size + j.size
    lanes(c, 0x25e2, staged, 0x528)
    lanes(c, 0x3b88, (0x388, 0x378, 0x2d0, 0x380), 0x528)
    return helper, decoder


def predict(raw, helper, decoder):
    # R_X86_64_PLT32 S + A - P, with S supplied by the other parent edge.
    return raw[:31] + pack("<i", decoder - 4 - (helper + 31)) + raw[35:]


def check(helper, decoder, destinations):
    row = rows[helper]
    assert row["symbol"].endswith("::next_element::<alt_state_decode::exch::BucketCounter>")
    assert row["end"] == helper + 141
    assert row["relocations"] == [{"offset": 31, "type": 4, "addend": -4}]
    raw = pool[row["offset"]:row["offset"] + 141]
    assert sha(raw) == row["body_sha256"] and raw[30:35] == b"\xe8" + bytes(4)
    placed = predict(raw, helper, decoder)
    assert edge(decode(placed, helper), 30) == decoder
    target = frame(helper, 141)
    assert sha(target) == row["target_body_sha256"]
    diff = [i for i in range(141) if raw[i] != target[i]]
    print("source", row["offset"], sha(raw), "raw differences", diff)
    print("predicted", placed.hex())
    print("observed ", target.hex())
    assert len(diff) == 3 and set(diff) <= set(range(31, 35))
    assert placed == target
    for wrong in [d for d in destinations if d != decoder] + [decoder + 1]:
        assert predict(raw, helper, wrong) != target
    for k in range(141):
        damaged = bytearray(target)
        damaged[k] ^= 1
        assert damaged != placed
    print("138/141 raw 137/137 fixed 141/141 predicted, rejected 2 siblings, +1 and 141 flips")
    for i in decode(placed, helper).values():
        show(i)
    return sha(raw)


def nested(va):
    # Relative offsets of both empty-container paths in the nested any_inner.
    c = decode(frame(va, 4888), va)
    for lo, hi in [(0x53, 0x74), (0xfc, 0x123), (0x784, 0x7ab),
                   (0x973, 0xa46), (0xae1, 0xaee), (0x1054, 0x1059),
                   (0x106e, 0x10c9)]:
        assert lo in c
        for k, i in c.items():
            if lo <= k < hi:
                show(i)
    for at, dest in [(0x62, 0xfc), (0x6f, 0x784), (0x11d, 0x973),
                     (0x7a5, 0xae1), (0xae9, 0x1054), (0x1057, 0x106e),
                     (0xa41, 0x10c0)]:
        assert c[at].operands[0].imm == va + dest
    assert c[0x97b].operands[1].imm == c[0x107b].operands[1].imm == 0xf6401a
    assert c[0x1087].mnemonic == "punpckldq"
    shuffle = c[0x108b]
    assert shuffle.mnemonic == "pshufd"
    order = [(shuffle.operands[2].imm >> shift) & 3 for shift in (0, 2, 4, 6)]
    assert order == [1, 0, 2, 3]
    assert c[0x1083].op_str == "xmm1, ecx"
    assert c[0x1087].op_str == "xmm0, xmm1"
    assert c[0x99b].op_str == "rax, qword ptr [rsp + 0x88]"
    assert c[0x9cc].op_str == "qword ptr [rsp + 0xd0], rax"
    print("array dwords", [("seconds", "date", "fraction", "zero")[i] for i in order])


pool = (src / "bodies.bin").read_bytes()
census = (src / "census.json").read_bytes()
assert sha(pool) == "839ba10a03c052dc5cb16a2a2f18e3fc082600d07b9fb05f4c445396f6e16eae"
assert sha(census) == "fdbd52586467050e71e660da364042e7a6ec0f35f2b3a263f2877ed8edc319b7"
rows = {row["start"]: row for row in json.loads(census)["windows"]}
with open("artifacts/node/115/hl-node", "rb") as f:
    h = sha256()
    for block in iter(lambda: f.read(1048576), b""):
        h.update(block)
    assert h.hexdigest() == digest
    print("#115", digest, "Capstone", cs.__version__)
    elf = ELFFile(f)
    hdr = elf.get_section_by_name(".eh_frame_hdr")
    base = hdr["sh_addr"]
    data = hdr.data()
    assert data[:4] == bytes.fromhex("011b033b")
    index = {base + pc: base + off for pc, off in iter_unpack("<ii", data[12:])}
    if sys.argv[1:] == ["--baseline"]:
        print(*(root / "RE-005-node115-serialization-unit-partitions/README.md")
              .read_text(encoding="utf-8").splitlines()[74:76], sep="\n")
        for row in rows.values():
            if row["symbol"].endswith("::next_element::<alt_state_decode::exch::BucketCounter>"):
                start = row["start"]
                raw = pool[row["offset"]:row["offset"] + 141]
                target = frame(start, 141)
                print(row["symbol"], row["relocations"])
                print("compiled", raw.hex())
                print("observed", target.hex())
                print("raw equal", sum(x == y for x, y in zip(raw, target)))
        sys.exit(0)
    assert len(sys.argv) == 1
    edges = [parent(p) for p in parents]
    destinations = {d for _, d in edges}
    assert len(destinations) == len({s for s, _ in edges}) == 3
    assert len({check(s, d, destinations) for s, d in edges}) == 1
    for _, d in edges:
        nested(d)
    print("3 placements of one compiled helper, 414/423 -> 423/423, 411/411 fixed")
