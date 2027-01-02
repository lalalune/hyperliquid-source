"""Static #115 spot recipient comparison. Check the linked constants as well as the code."""
import json
import re
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-004-position-ratio-115")
from compare import ELFFile, c, extract, operands

VA, SIZE, RING = 0x3d4e900, 606, 0x4556d70
LOC, GOT, CALL = 0x64768d8, 0x64df830, 0x64e4eb0
LITERALS = [0x451210, 0x450170, 0x459510, 0x4590b8, 0x459010, 0x459090, 0x459360, 0x458d58]
USES = [(0x135, 2), (0x13d, 3), (0x154, 0), (0x15c, 1), (0x178, 4), (0x186, 5),
        (0x194, 5), (0x1a8, 6), (0x1c9, 7), (0x1f2, 0), (0x1fa, 1), (0x20e, 2), (0x216, 3)]
FIELDS = [(0xeb, 4, "binary_search_by", RING, -4)]
FIELDS.extend((pos, 2, ".LCPI0_" + str(idx), LITERALS[idx], -4) for pos, idx in USES)
FIELDS.extend([(0x254, 2, ".data.rel.ro.", LOC, -4), (0x25a, 9, "unwrap_failed", GOT, -4)])


NUMBER = 0x3ef2dc0
NUMBER_FIELDS = [
    (103, 4, "peek_error", 0x3ef1a90, -4),
    (151, 4, "parse_integer", 0x3ef2440, -4),
    (206, 4, "parse_integer", 0x3ef2440, -4),
    (268, 2, "anon.", 0x646b0f0, -4),
    (284, 9, "invalid_type", 0x64e0900, -4),
    (305, 2, ".data.rel.ro.", 0x647b210, -4),
    (318, 4, "peek_invalid_type", 0x3ef2ab0, -4),
    (332, 4, "fix_position", 0x4671240, -4),
    (354, 2, ".data.rel.ro.", 0x647b210, -4),
    (370, 9, "invalid_value", 0x64e0910, -4),
    (379, 2, ".data.rel.ro.", 0x647dd08, -4),
    (385, 9, "panic_const_add_overflow", 0x64df520, -4),
]


def number(directory):
    found = []
    for path in sorted((directory / "json").glob("rate.rate.*.o")):
        with path.open("rb") as stream:
            e = ELFFile(stream)
            for s in e.iter_sections():
                if s.name.startswith(".text.") and "$u20$u64$GT$11deserialize" in s.name:
                    found.append((s.name, *extract(e, s.name)))
    result, = found
    return result


def fee_path(read, fdes, rela):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    slots = {0x64e0900: 0x5c54bd0, 0x64e0910: 0x5c54c30, 0x64df520: 0x1681da0,
             0x646b108: 0x38db960, 0x647b228: 0x38db960, 0x647dd08: 0x4365e0}
    assert all(rela[k] == v for k, v in slots.items())
    assert all(v in fdes for _, k, _, v, _ in NUMBER_FIELDS if k == 4)
    for a in (0x646b0f0, 0x647b210):
        assert read(a, 24) == struct.pack("<QQQ", 0, 0, 1)
    assert read(0x647dd10, 16) == struct.pack("<QII", 60, 570, 9)
    assert read(0x4365e0, 60).endswith(b"serde_json/src/read.rs")
    # A nearby usize reader matches under exactly the same mask. Bind the
    # diagnostic through each actual table, including the negative control.
    diagnostic = {}
    for visitor, fmt, word in [(NUMBER, 0x38db960, b"u64"), (0x3ef3110, 0x38db760, b"usize")]:
        assert fdes[visitor]["end"] == visitor + 389
        tables = [visitor+i+4+c.word(read(visitor+i, 4), 0) for i in (268, 305, 354)]
        assert tables[0] != tables[1] == tables[2]
        assert all(rela[t+24] == fmt for t in tables)
        code = read(fmt, 25)
        assert code[11:14] == b"\x48\x8d\x35" and code[18] == 0xba
        assert c.word(code, 19) == len(word)
        literal = fmt + 18 + c.word(code, 14)
        assert read(literal, len(word)) == word
        diagnostic[hex(visitor)] = dict(tables=tables, formatter=fmt, code=code.hex(),
                                        literal=literal, text=word.decode())
    key = b"deployer_trading_fee_share"
    assert read(0x410b924 - 0x394973d, 26) == key
    assert read(0x3d33b01 - 0x357a107, 16) == key[10:]
    assert read(0x3d33b0d - 0x357a11d, 16) == key[:16]
    # Offsets are link-time VAs. Keep exact raw instructions at each assertion.
    flow = {}
    checks = {
        (0x3c446d0, 1211): {
            0x3c449d5: "mov rdx, qword ptr [r14 + 0x118]",
            0x3c449e2: "call 0x3d33ac0"},
        (0x3d33ac0, 252): {
            0x3d33ae2: "mov byte ptr [rcx + rax], 0xba",
            0x3d33afa: "movups xmm0, xmmword ptr [rip - 0x357a107]",
            0x3d33b06: "movups xmm0, xmmword ptr [rip - 0x357a11d]",
            0x3d33b26: "call 0x3d51450"},
        (0x3eedde0, 115): {
            0x3eede20: "call 0x3ef2dc0", 0x3eede25: "cmp rax, 1",
            0x3eede29: "jne 0x3eede40", 0x3eede40: "mov qword ptr [rbx], 1",
            0x3eede47: "mov qword ptr [rbx + 8], rdx"},
        (0x4109400, 16869): {
            0x4109adf: "cmp qword ptr [rsp + 0x2a0], 0",
            0x4109ae8: "jne 0x410be11", 0x410a0df: "call 0x3ef2dc0",
            0x410a0e4: "mov qword ptr [rsp + 0x2c8], rdx",
            0x410a0ec: "cmp rax, 1", 0x410a0f0: "je 0x410aeb8",
            0x410a0f6: "mov eax, 1", 0x410a0fb: "mov qword ptr [rsp + 0x2a0], rax",
            0x410b830: "test byte ptr [rsp + 0x2a0], 1", 0x410b838: "je 0x410b91d",
            0x410b91d: "lea rax, [rip - 0x394973d]",
            0x410b929: "mov qword ptr [rsp + 0x58], 0x1a",
            0x410b96a: "mov qword ptr [rsp + 0x2d8], 2",
            0x410bbe9: "mov rax, qword ptr [rsp + 0x2c8]",
            0x410bbf1: "mov qword ptr [rsp + 0x3f0], rax",
            0x410cc4a: "call 0x3eedde0", 0x410cc57: "cmp rax, 2",
            0x410cc5b: "jne 0x410cca8", 0x410cca8: "cmp eax, 1",
            0x410ccab: "jne 0x410d259", 0x410ccb1: "mov rax, qword ptr [rsp + 0x138]",
            0x410ccb9: "mov qword ptr [rsp + 0x2d0], rax",
            0x410d138: "mov rax, qword ptr [rsp + 0x2d0]",
            0x410d140: "mov qword ptr [rsp + 0x3f0], rax",
            0x410a23f: "lea rsi, [rsp + 0x2d8]", 0x410a247: "mov edx, 0x158",
            0x410b328: "lea rsi, [rsp + 0x2d8]", 0x410b330: "mov edx, 0x158",
            0x410b419: "lea rdi, [r13 + 0x10]", 0x410b425: "mov edx, 0x148"},
    }
    for (a, n), wanted in checks.items():
        assert fdes[a]["end"] == a+n
        buf = read(a, n)
        code = {pc: (size, op+" "+arg) for pc, size, op, arg in md.disasm_lite(buf, a)}
        rows = {}
        for pc, expected in wanted.items():
            size, actual = code[pc]
            assert actual == expected, (hex(pc), actual)
            rows[hex(pc)] = [actual, read(pc, size).hex()]
        flow[hex(a)] = dict(fde=fdes[a], sha256=c.sha(buf), instructions=rows)
    print("0x4109400 map and sequence, 0x3c446d0 writer, row +0x118, number", hex(NUMBER))
    return dict(key=key.decode(), slots=slots, flow=flow, diagnostic=diagnostic)


def load(directory):
    found, constants = {}, {}
    for path in sorted(directory.glob("*.o")):
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            for section in elf.iter_sections():
                name = section.name
                if not name.startswith(".text.") or (name != ".text.recipient" and "binary_search_by" not in name):
                    continue
                assert elf.get_section_by_name(".gcc_except_table." + name[6:]) is None
                key = VA if name == ".text.recipient" else RING
                assert key not in found
                found[key] = (name, *extract(elf, name))
                if key == VA:
                    for i, a in enumerate(LITERALS):
                        sym, = elf.get_section_by_name(".symtab").get_symbol_by_name(".LCPI0_" + str(i))
                        sec = elf.get_section(sym["st_shndx"])
                        size = 16 if i < 2 else 8
                        off = sym["st_value"]
                        assert sec.name == ".rodata.cst" + str(size) and off + size <= sec.data_size
                        constants[a] = sec.data()[off:off+size].hex()
    assert found[VA][2][0]["symbol"] == found[RING][0][6:]
    found[NUMBER] = number(directory)
    return found, constants


def measure(directory):
    image = (c.ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert c.sha(image) == c.DIGEST
    print("RE-004 #3908 Linux x86-64 node #115", c.DIGEST)
    sections = {s["name"]: s for s in c.sections(image)}
    fdes = {f["start"]: f for f in c.fde_extents(image)[1] if f["section"] == ".text"}

    def read(a, n):
        s, = [s for s in sections.values() if s["address"] and
              s["address"] <= a and a+n <= s["address"] + s["size"]]
        off = a - s["address"] + s["offset"]
        return image[off:off+n]

    rela = sections[".rela.dyn"]
    ptr = {}
    for pos, kind, dst in struct.iter_unpack("<QQq", read(rela["address"], rela["size"])):
        if pos in (GOT, CALL, LOC):
            assert kind == 8 and pos not in ptr
            ptr[pos] = dst
    assert ptr == {GOT: 0x1680c10, CALL: VA, LOC: 0x432b6f} and ptr[GOT] in fdes
    raw = read(LOC, 24)
    assert struct.unpack("<QQII", raw)[1:] == (19, 119, 33)
    assert read(ptr[LOC], 19) == b"l1/src/spot_meta.rs"
    print("Checked RELATIVE slots", {hex(k): hex(v) for k, v in ptr.items()})
    start, begin, stop = 0x22e6390, 0x22e6595, 0x22e666c
    assert start < begin < stop <= fdes[start]["end"]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    code = {a: (m, op) for a, _, m, op in md.disasm_lite(read(start, stop-start), start)}
    assert code[begin] == ("lea", "rsi, [r14 + 0x10]")
    assert code[0x22e6599] == ("lea", "rdi, [rsp + 0x10]")
    assert code[0x22e659e] == ("mov", "rdx, rbp")
    assert code[0x22e65a1] == ("mov", "rcx, r15")
    pc = 0x22e65a4
    assert code[pc][0] == "call" and read(pc, 2) == b"\xff\x15"
    assert pc + 6 + c.word(read(pc, 6), 2) == CALL
    assert code[0x22e65aa] == ("cmp", "dword ptr [rsp + 0x10], 1")
    assert code[0x22e65af] == ("jne", hex(stop))
    assert code[0x22e65cc] == ("mov", "r12, qword ptr [rsp + 0x30]")
    assert code[0x22e6649] == ("add", "rax, r12")
    assert code[0x22e6652] == ("mov", "qword ptr [rbx], rax")
    assert code[0x22e6655] == ("sub", "r15, r12")
    assert code[0x22e6658] == ("jae", hex(stop))
    assert code[0x22e6661] == ("xor", "r15d, r15d")
    caller = dict(fde=fdes[start], start=begin, raw=read(begin, stop-begin).hex())
    print(hex(pc), "credit then remainder", c.sha(read(begin, stop-begin)))

    # Independent cross-check on the two in-lane setter instances. These
    # are already credited, so retain only their evidence as context.
    readers = {a: (m, op) for a, _, m, op in md.disasm_lite(read(VA, SIZE), VA)}
    assert readers[VA + 0xb] == ("cmp", "rdx, qword ptr [rsi + 0x28]")
    assert readers[VA + 0x15] == ("mov", "rbx, qword ptr [rsi + 0x20]")
    assert readers[VA + 0x19] == ("imul", "rax, rdx, 0x158")
    for pc in (0x3d4e9ef, 0x3d4ea1d, 0x3d4eada):
        assert readers[pc] == ("mov", "rsi, qword ptr [rbx + 0x118]")
    setters = []
    for start, chain in [(0x55cec80, 0xb9a), (0x55ced50, 0x170a)]:
        assert fdes[start]["end"] == start + 199
        buf = read(start, 199)
        ops = {a-start: (m, op) for a, _, m, op in md.disasm_lite(buf, start)}
        assert ops[0] == ("cmp", "rdx, qword ptr [rsi + 0xb8]")
        assert ops[7] == ("jae", hex(start + 0xb9))
        assert ops[0xd] == ("cmp", "rcx, 0x186a0")
        assert ops[0x14] == ("jbe", hex(start + 0x32))
        assert ops[0x16] == ("mov", "word ptr [rdi], 0xee")
        assert ops[0x32] == ("mov", "rax, qword ptr [rsi + 0xb0]")
        assert ops[0x39] == ("imul", "r8, rdx, 0x158")
        assert ops[0x40] == ("mov", "r9, qword ptr [rax + r8 + 0x118]")
        assert ops[0x48] == ("cmp", "rdx, 0xc3")
        assert ops[0x51] == ("cmp", f"byte ptr [rsi + {hex(chain)}], 3")
        assert ops[0x8a] == ("add", "rax, r8")
        assert ops[0x8d] == ("mov", "qword ptr [rax + 0x118], rcx")
        assert ops[0x94] == ("mov", "word ptr [rdi], 0x1a2")
        setters.append(dict(fde=fdes[start], raw=buf.hex(), chain_offset=chain))
        print(hex(start), "setter cap 100000, stride 344, field +0x118", c.sha(buf))

    path = fee_path(read, fdes, {pos: v for pos, kind, v in struct.iter_unpack(
        "<QQq", read(rela["address"], rela["size"])) if kind == 8})
    items, literals = load(directory / "first")
    assert (items, literals) == load(directory / "second")
    for a, value in literals.items():
        assert read(a, len(value)//2).hex() == value
        print(hex(a), value)
    docs = {}
    for a, size, fields in [(VA, SIZE, FIELDS), (RING, 289, []), (NUMBER, 389, NUMBER_FIELDS)]:
        section, body, rel, frame, cie = items[a]
        f = fdes[a]
        assert len(body) == f["end"] - a == size
        target = read(a, size)
        placed = c.place(a, body, rel, fields, target)
        operands(a, target, fields)
        stats = c.compare(body, target, rel)
        assert stats["relocation_qualified"] and stats["raw_equal_bytes"] == {VA: 543, NUMBER: 342, RING: 289}[a]
        linked, common = (c.frame(image, f[k]) for k in ("fde", "cie"))
        assert f["fde"] + 8 + c.word(linked, 8) == a and f["fde"] + 4 - c.word(linked, 4) == f["cie"]
        assert f["lsda"] is None and cie == common and frame[12:] == linked[12:] + bytes(0 if a == NUMBER else 4)
        assert c.word(frame, 12) == size
        peers = [v for v, row in fdes.items() if row["end"] - v == size]
        twins = [v for v in peers if c.compare(body, read(v, size), rel)["relocation_qualified"]]
        assert a in twins
        if a == VA:
            assert twins == [a]
        for i in range(size + len(fields)):
            damaged = bytearray(target)
            expected = fields.copy()
            if i < size:
                damaged[i] ^= 1
            else:
                j = i-size
                off, kind, role, dst, add = expected[j]
                expected[j] = (off, kind, role, dst+1, add)
            try:
                c.place(a, body, rel, expected, damaged)
            except AssertionError:
                continue
            raise ValueError(f"accepted mutation {i}")
        print(hex(a), stats["raw_equal_bytes"], "/", size, "raw,", len(fields), "placed, CFI checked,",
              len(twins), "matches among", len(peers), "FDEs,", size, "mutations and", len(fields), "shifts rejected")
        docs[a] = dict(symbol=section, start=a, end=f["end"], fde=f, source_body_sha256=c.sha(body),
                       target_body_sha256=c.sha(target), placed_sha256=placed, target_hex=target.hex(),
                       source_frame=frame.hex(), target_frame=linked.hex(), source_cie=cie.hex(),
                       target_cie=common.hex(), relocations=rel, placements=fields, comparison=stats,
                       masked_matches=twins)
    docs[VA]["source_offset"] = 0
    visitor = docs[NUMBER]
    assert 0x3ef3110 in visitor["masked_matches"]
    print("Adjacent usize visitor 0x3ef3110 matches mask, rejected by diagnostic and call site")
    # Full names are compared across builds and preserved in the log. Cargo
    # incorporates checkout-dependent metadata into the symbol suffixes.
    for item in [visitor, *visitor["relocations"]]:
        print(item["symbol"])
        item["symbol"] = re.sub(r"17h[0-9a-f]{16}E|(?<=anon\.)[0-9a-f]{32}|\.llvm\.\d+$",
                                "", item["symbol"])
    docs[NUMBER]["source_hex"] = items[NUMBER][1].hex()
    path["visitor"] = docs[NUMBER]
    docs[RING]["source_hex"] = items[RING][1].hex()
    return items[VA][1], dict(target_sha256=c.DIGEST, records=[docs[VA]], caller=caller, slots=ptr, setters=setters,
                              location=raw.hex(), literals=literals, support=docs[RING], fee_path=path)
if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    blob, doc = measure(Path(sys.argv[1]))
    for filename, data in [("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if sys.argv[2:] == ["--generate"]:
            (HERE / filename).write_bytes(data)
        assert (HERE / filename).read_bytes() == data
        print(filename, c.sha(data))
