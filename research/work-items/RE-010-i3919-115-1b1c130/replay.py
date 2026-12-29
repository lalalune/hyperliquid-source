"""Static #115 uobc slices. Compile only the local model, never execute an object."""
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack
from subprocess import run
from tempfile import TemporaryDirectory
import capstone as cs
from capstone.x86 import X86_REG_RSP, X86_REG_RIP
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
here = Path(__file__).resolve().parent
start = 0x1b1c130
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
with open("artifacts/node/115/hl-node", "rb") as f:
    h = sha256()
    for chunk in iter(lambda: f.read(1 << 20), b""):
        h.update(chunk)
    assert h.hexdigest() == digest
    print("RE-010 #3919 #115", digest)
    elf = ELFFile(f)

    def read(va, size):
        f.seek(next(elf.address_offsets(va, size)))
        return f.read(size)

    hdr = elf.get_section_by_name(".eh_frame_hdr")["sh_addr"]
    assert read(hdr, 4) == bytes.fromhex("011b033b")
    pc, off = unpack("<ii", read(hdr + 12 + 8 * 11177, 8))
    assert hdr + pc == start
    fde = hdr + off
    length, back, delta, size = unpack("<IIiI", read(fde, 16))
    cie = fde + 4 - back
    assert read(cie + 8, 6) == b"\1zPLR\0" and read(cie + 24, 1) == b"\x1b"
    assert length == 80 and fde + 8 + delta == start and size == 16670
    body = read(start, size)
    print("FDE", hex(fde), hex(start), hex(start + size), size, sha256(body).hexdigest())
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = {i.address - start: i for i in md.disasm(body, start)}
    assert sum(i.size for i in ins.values()) == size

    def rip(at, index=1):
        i = ins[at]
        m = i.operands[index].mem
        assert m.base == X86_REG_RIP
        return i.address + i.size + m.disp

    table = rip(0x2f9)
    slot = table + 16 * 4
    field = read(rip(0x2eb4), 4)
    fmt = read(rip(0x2ee8), 17)
    assert field == b"uobc" and fmt == b"\x11duplicate field "
    print("slot16", hex(slot), read(slot, 4).hex(), hex(rip(0x2eb4)), field,
          hex(rip(0x2ee8)), fmt)
    got = rip(0x19ce, 0)
    assert got == rip(0x3e36, 0)
    rel = elf.get_section_by_name(".rela.dyn")
    sym = elf.get_section(rel["sh_link"])
    r = next(r for r in rel.iter_relocations() if r["r_offset"] == got)
    assert r["r_info_type"] == 6 and sym.get_symbol(r["r_info_sym"]).name == "memcpy"
    print("memcpy GLOB_DAT", hex(got))
    entry = read(slot, 4)


def span(a, b):
    while a < b:
        yield ins[a]
        a += ins[a].size
    assert a == b


for a, b in [(0x211, 0x21c), (0x2e5, 0x309), (0x461, 0x4d4),
             (0x2eb4, 0x2f07), (0x2116, 0x2143), (0x25e2, 0x261e),
             (0x26de, 0x26ed), (0x2bb6, 0x2c25), (0x3b88, 0x3bc4),
             (0x3cb8, 0x3cc5), (0x3e21, 0x3e5f), (0x19b7, 0x19d4)]:
    for i in span(a, b):
        print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


def dispatch(raw):
    assert table + unpack("<i", raw)[0] == start + 0x461
    assert ins[0x469].operands[0].imm == start + 0x2eb4
    assert ins[0x47c].operands[0].imm == 0x19e4e10
    assert ins[0x2bc3].operands[0].imm == 0x18bc160


dispatch(entry)
# Evaluate only the selected scalar moves and zero tests. Inputs are post-call
# slots on the success path. Unrelated visitor fields are outside this slice.
def trace(seq, values, pad, branch=None):
    count, date, low, high = values
    stack = bytearray([0xa5]) * 0x658
    regs = {"rcx": 0}

    def key(op):
        return i.reg_name(op.reg).replace("eax", "rax").replace("ecx", "rcx")

    def operand(op):
        if op.type == cs.CS_OP_IMM:
            return op.imm
        if op.type == cs.CS_OP_REG:
            return regs[key(op)]
        assert op.mem.base == X86_REG_RSP and not op.mem.index
        return int.from_bytes(stack[op.mem.disp:op.mem.disp + op.size], "little")

    def execute(a, b):
        nonlocal i, zero
        for i in span(a, b):
            dst, src = i.operands
            value = operand(src)
            if i.mnemonic == "cmp":
                zero = operand(dst) == value
                continue
            if i.mnemonic == "test":
                zero = operand(dst) & value == 0
                continue
            if i.mnemonic == "xor":
                assert dst.reg == src.reg
                value = 0
            elif i.mnemonic in ("cmove", "cmovne"):
                if (i.mnemonic == "cmove") != zero:
                    continue
            else:
                assert i.mnemonic == "mov"
            if dst.type == cs.CS_OP_REG:
                regs[key(dst)] = value
            else:
                assert dst.mem.base == X86_REG_RSP and not dst.mem.index
                stack[dst.mem.disp:dst.mem.disp + dst.size] = value.to_bytes(dst.size, "little")

    i = zero = None
    payload = pack("<QIIII", count, date, low, high, pad)
    if seq:
        stack[0x80:0x98] = payload
        execute(0x2bd8, 0x2c25)
        execute(0x3b88, 0x3bc4)
    else:
        execute(0x211, 0x21c)
        execute(0x461, 0x469)
        assert zero
        if date:
            stack[0x118:0x130] = payload
            execute(0x493, 0x4cf)
            execute(0x461, 0x469)
            assert not zero and ins[0x469].mnemonic == "jne"
        execute(0x2116, 0x211e)
        assert ins[0x211e].operands[0].imm == start + 0x2143
        cond = branch or ins[0x211e].mnemonic
        assert cond in ("jne", "je")
        if zero == (cond == "jne"):
            execute(0x2120, 0x2143)
        execute(0x25e2, 0x261e)
    return stack[0x528:0x540]


cases = [(0, 0, 0, 0), (2**64-1, 0, 7, 9), (0, 1, 2, 3),
         (2**64-1, 2**32-1, 0, 2**32-1), (23, 0xf6401a, 123, 456)]
# Emit only initialized Rust members, never materialize Rust padding.
source = (here / "counter.rs").read_text(encoding="utf-8")
for n, (count, date, low, high) in enumerate(cases):
    source += f"""
#[no_mangle]
pub static CASE{n}: [u32; 5] = {{
    let c = resolve({count}, {date}, [{low}, {high}]);
    [c.count as u32, (c.count >> 32) as u32, c.date.get(),
     c.time_words[0], c.time_words[1]]
}};
"""
rustc = ["rustup", "run", "1.95.0", "rustc"]
print(run(rustc + ["-V"], capture_output=True, check=True, text=True).stdout.strip())
with TemporaryDirectory() as tmp:
    obj = Path(tmp) / "counter.o"
    run(rustc + ["--edition=2021", "--crate-name=counter", "--crate-type=lib",
                 "--target=x86_64-unknown-linux-gnu", "-O", "--emit=obj", "-o", obj, "-"],
        input=source, check=True, text=True)
    with obj.open("rb") as f:
        elf = ELFFile(f)
        print("object", sha256(obj.read_bytes()).hexdigest())
        for n, values in enumerate(cases):
            expected = elf.get_section_by_name(f".rodata.CASE{n}").data()
            assert len(expected) == 20
            for pad in (0, 0xdeadbeef):
                m, s = (trace(seq, values, pad) for seq in (False, True))
                print(values, "rust", expected.hex(), "map", m.hex(), "seq", s.hex())
                assert m[:20] == s[:20] == expected
                assert s[20:] == pack("<I", pad)
                assert m[20:] == (s[20:] if values[1] else b"\xa5" * 4)
            assert trace(False, values, 0, "je")[:20] != expected

try:
    dispatch(bytes([entry[0] ^ 1]) + entry[1:])
except AssertionError:
    print("rejected altered dispatch | inverted default differs 5/5 | 20/20 payload checks pass")
else:
    raise AssertionError("accepted changed table entry")
