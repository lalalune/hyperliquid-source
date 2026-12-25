"""RE-002 #3929. Static check of the tracing expansion in Pending::fulfill."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_OP_IMM, X86_OP_REG, X86_OP_MEM, X86_REG_RIP
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("enable assertions")

digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
panic = b"FieldSet corrupted (this is a bug)"
source_pins = {
    "0.1.41": (
        "6c23bca19dcda69692ad102f2c395d5f098635cdcd27091c467837251827522f",
        "ba1df10032f8832536dfdd43e567dc0e260d8679fea30ccf68061bc58f9e1cce",
        "7a934a9dcec4f847c2b1534f49417dba2068050af017a857e12b660ac06f9a6f",
    ),
    "0.1.44": (
        "b7e201be4f3872fe25da1fa45aa404c8751a661755d4883fdbb5c0c558303e6d",
        "4c367e39d560ae169afcf1b15c618011f5a8c198cab1504a86b4576d5c3fdb30",
        "217a90d94806a478c9142a14ff27b745856fd21a4ee95aee915dd396c96a44bd",
    ),
}
for component, version, macro in (("base", "0.1.41", "valueset"),
                                  ("db", "0.1.44", "valueset_all")):
    root = Path(f"src/node115-{component}/vendor/tracing-{version}")
    manifest = (root / "Cargo.toml").read_bytes()
    assert all(x in manifest for x in (b'name = "tracing"', b'license = "MIT"',
                                       f'version = "{version}"'.encode()))
    source = (root / "src/macros.rs").read_bytes()
    lib = (root / "src/lib.rs").read_bytes()
    hashes = tuple(sha256(x).hexdigest() for x in (manifest, source, lib))
    assert hashes == source_pins[version]
    assert b"interest.is_always() || crate::dispatcher::get_default(|default| default.enabled(meta))" in lib
    event = source.split(b"macro_rules! event {", 1)[1].split(b"\n}", 1)[0]
    assert b"Event::dispatch" in event
    assert set(x.split(b"!", 1)[0] for x in event.split(b"$crate::")[1:]
               if x.startswith(b"valueset")) == {macro.encode()}
    body = source.split(f"macro_rules! {macro} {{".encode(), 1)[1].split(b"\n}", 1)[0]
    if component == "base":
        assert b'Iterator::next(&mut iter).expect("' + panic + b'")' in body
        assert b"(&$next," in body and b"$fields.value_set(" in body
    else:
        assert panic not in body and b"$fields.value_set_all(" in body
        assert b"Option::Some(&$crate::__macro_support::format_args!" in body
    print(root, macro, "manifest/macros/lib", *hashes)

stream = open("artifacts/node/115/hl-node", "rb")
assert sha256(stream.read()).hexdigest() == digest
elf = ELFFile(stream)
assert elf["e_machine"] == "EM_X86_64" and elf.little_endian
print("node115", digest)


def read(va, length):
    stream.seek(next(elf.address_offsets(va, length)))
    data = stream.read(length)
    assert len(data) == length
    return data


rel = {slot: value for slot, kind, value in
       iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if kind == 8}


def word(va):
    return rel[va] if va in rel else int.from_bytes(read(va, 8), "little")


def string(va):
    return read(rel[va], word(va + 8))


base = 0x2e8c660
dwarf = elf.get_dwarf_info()
s = dwarf.eh_frame_sec
frames = CallFrameInfo(s.stream, s.size, s.address, dwarf.structs, for_eh_frame=True)
fde = frames._parse_entry_at(0x11b8730 - s.address)
assert (fde["initial_location"], fde["address_range"], fde.lsda_pointer) == (base, 430, 0x28d664)
table = fde.get_decoded().table
assert [(r["pc"] - base, r["cfa"].reg, r["cfa"].offset) for r in table] == [
    (pc, 7, n) for pc, n in [(0, 8), (2, 16), (3, 24), (10, 208), (101, 24),
                             (102, 16), (104, 8), (105, 208)]]
for reg, offset in [(3, -24), (14, -16), (16, -8)]:
    rule = table[-1][reg]
    assert (rule.type, rule.arg) == ("OFFSET", offset)
print("FDE", read(0x11b8730, 52).hex(), "CFA rsp+208 from +0x69, rbx/-24 r14/-16 rip/-8")
code = read(base, fde["address_range"])
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
ins = {i.address - base: i for i in md.disasm(code, base)}
assert sum(i.size for i in ins.values()) == len(code)
print("caller", hex(base), len(code), sha256(code).hexdigest())


def rip(i):
    operand = i.operands[-1]
    assert operand.type == X86_OP_MEM and operand.mem.base == X86_REG_RIP
    return i.address + i.size + operand.mem.disp


def rows(raw):
    # LPStart omitted, indirect pcrel sdata4 type table, ULEB call sites.
    assert raw[:5] == bytes.fromhex("ff9b1d0117")
    pos = 5

    def uleb():
        nonlocal pos
        value = 0
        for shift in range(0, 64, 7):
            byte = raw[pos]
            pos += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value
        raise ValueError("long ULEB")

    result = []
    while pos < 28:
        start, size, pad, action = (uleb() for _ in range(4))
        result.append((start, start + size, pad, action))
    assert pos == 28
    return result


calls = {0x51: 0x2e889f0, 0x59: 0x2e8b7a0, 0x89: 0x5cffdc0, 0x144: 0x5d004c0,
         0x15d: 0x5d000d0, 0x183: 0x1680bd0, 0x191: 0x2e8b940, 0x19b: 0x2e8b700,
         0x1a3: 0x63f0a50, 0x1a8: 0x1680cab}
assert {pc for pc, i in ins.items() if i.mnemonic == "call"} == calls.keys()


def placements(raw, verbose=False):
    entries = rows(raw)
    for pc, target in calls.items():
        i = ins[pc]
        direct = i.operands[0].type == X86_OP_IMM
        assert (i.operands[0].imm if direct else rel[rip(i)]) == target
        matches = [(pad, action) for start, end, pad, action in entries
                   if start <= pc and pc + i.size <= end]
        expected = ((0x18b, 0) if pc in (0x89, 0x144, 0x15d, 0x183)
                    else (0x1a8, 1) if pc in (0x191, 0x19b) else (0, 0))
        assert matches == [expected], "wrong call protection"
        if verbose:
            print(hex(i.address), i.bytes.hex(), "-" if direct else hex(rip(i)),
                  hex(target), "pad", hex(base + expected[0]) if expected[0] else "-", expected[1])
    assert entries == [(0, 134, 0, 0), (134, 393, 395, 0),
                       (398, 416, 424, 1), (416, 430, 0, 0)]


lsda = read(fde.lsda_pointer, 28)
print("LSDA", hex(fde.lsda_pointer), lsda.hex(), rows(lsda))
placements(lsda, True)
plt = next(md.disasm(read(calls[0x1a3], 6), calls[0x1a3]))
assert plt.mnemonic == "jmp"
jmp = elf.get_section_by_name(".rela.plt")
symbols = elf.get_section(jmp["sh_link"])
assert [symbols.get_symbol(x["r_info_sym"]).name for x in jmp.iter_relocations()
        if x["r_offset"] == rip(plt) and x["r_info_type"] == 7] == ["_Unwind_Resume"]
print("resume", plt.bytes.hex(), hex(rip(plt)), "_Unwind_Resume")

# Bind the event to the mutable callsite and its independently relocated Location.
site = rip(ins[0x69]) - 16
assert all(rip(ins[x]) == site for x in (0x7f, 0x93, 0x156))
meta = rel[site]
assert rel[meta + 64] == site and read(site + 16, 1) == b"\xff"
assert string(meta + 32) == b"hyper::upgrade"
assert string(rel[meta + 48]) == b"message" and word(meta + 56) == 1
loc = rip(ins[0x177])
path = string(meta + 96)
assert path == string(loc) == b"z_forks/hyper-fork/src/upgrade.rs"
assert string(meta + 16) == b"event " + path + b":217"
assert word(meta + 8) == (217 << 32) + 1 and word(loc + 16) == (9 << 32) + 217
assert read(rip(ins[0x170]), ins[0x17e].operands[1].imm) == panic
print("site/meta/location", hex(site), hex(meta), hex(loc), string(meta + 16).decode(), panic.decode())


def check_ops(offset, expected):
    for spec in expected:
        i = ins[offset]
        assert (i.mnemonic + " " + i.op_str) == spec
        offset += i.size


check_ops(10, ["mov rbx, rsi", "mov r14, rdi", "mov qword ptr [rsp + 8], rdi"])
check_ops(0x86, ["movzx esi, al"])
assert ins[0x7f].mnemonic == "mov" and ins[0x7f].op_str.startswith("rdi, ")
fast = read(calls[0x89], 20)
assert [(i.mnemonic, i.op_str) for i in md.disasm(fast, calls[0x89])][3:] == [
    ("mov", "al, 1"), ("cmp", "sil, 2"), ("jne", "0x5cffdd4"),
    ("add", "rsp, 8"), ("pop", "rbx"), ("pop", "r14"), ("ret", "")]
print("enabled", code[0x7f:0x8f].hex(), "interest=2 fast return", fast.hex())
check_ops(0x9a, ["mov rcx, qword ptr [rax + 0x38]", "test rcx, rcx", "je 0x2e8c7d0"])
check_ops(0x18b, ["mov r14, rax", "mov rdi, rbx", "call 0x2e8b940",
                  "lea rdi, [rsp + 8]", "call 0x2e8b700", "mov rdi, r14", "call 0x63f0a50"])
print("save", code[10:21].hex(), "cleanup", code[0x18b:].hex())

# Evaluate only the enabled, nonempty straight-line construction. Negative
# addresses denote stack locations. Read ELF pointers through RELATIVE addends.
def layout(data):
    stack = -0x1000
    regs = {"rsp": stack}
    memory = {}
    for i in md.disasm(data, base + 0x93):
        if i.mnemonic in ("test", "je"):
            continue
        assert i.mnemonic in ("mov", "movups", "lea")
        dst, src = i.operands

        def address(op):
            assert not op.mem.index
            if op.mem.base == X86_REG_RIP:
                return rip(i)
            return regs[i.reg_name(op.mem.base)] + op.mem.disp

        if src.type == X86_OP_MEM:
            addr = address(src)
            assert i.mnemonic == "lea" or addr > 0
            value = addr if i.mnemonic == "lea" else word(addr)
            if src.size == 16:
                value = (value, word(addr + 8))
        elif src.type == X86_OP_REG:
            value = regs[i.reg_name(src.reg)]
        else:
            assert src.type == X86_OP_IMM
            value = src.imm
        if dst.type == X86_OP_REG:
            regs[i.reg_name(dst.reg)] = value
        else:
            assert dst.type == X86_OP_MEM and dst.size in (8, 16)
            addr = address(dst)
            if dst.size == 16:
                memory[addr], memory[addr + 8] = value
            else:
                memory[addr] = value

    def words(ptr, n):
        return tuple(memory[ptr + 8 * j] for j in range(n))

    event = regs["rdi"]
    assert event == stack + 0x20 and memory[event] == 1 and memory[event + 24] == meta
    values = memory[event + 16]
    pair, count, fields = words(values, 3)
    assert (values, pair, count, fields) == (stack + 80, stack + 104, 1, meta + 48)
    field, args, vtable = words(pair, 3)
    assert field == stack + 128 and args == stack + 16
    assert words(field, 5) == tuple(word(fields + k) for k in range(0, 32, 8)) + (0,), "bad Field"
    assert (word(vtable + 8), word(vtable + 16), rel[vtable + 24]) == (16, 8, 0x5d00090)
    literal, tag = words(args, 2)
    assert tag == 47 and read(literal, tag >> 1) == b"pending upgrade fulfill"
    print("event/values/pair/field/args rsp+", *(hex(x - stack) for x in
          (event, values, pair, field, args)), "vtable", hex(vtable), "literal", hex(literal), tag)


block = code[0x93:0x144]
print("construction", block.hex())
layout(block)


def reject(fn, raw, offset, change, reason):
    altered = bytearray(raw)
    altered[offset] ^= change
    try:
        fn(bytes(altered))
    except AssertionError as error:
        if str(error) != reason:
            raise
        print("REJECT", fn.__name__, hex(offset), hex(raw[offset]), "->", hex(altered[offset]), reason)
        return
    raise AssertionError("corruption accepted")


# Redirect pad +395 to valid instruction +398, skipping the exception save.
reject(placements, lsda, 14, 5, "wrong call protection")
# Replace the explicit Field index 0 with 1 in a single-field event.
reject(layout, block, 0xd7 - 4 - 0x93, 1, "bad Field")
print("PASS")
