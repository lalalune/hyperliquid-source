"""Static RE-010 backstop lot conversion replay. Run from repository root."""
from pathlib import Path
import hashlib
import sys
import capstone as cs

sys.path.insert(0, "tools")
import x86_115 as x

digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
image = x.load_image(expected=digest)
print(digest, "capstone", cs.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
rel = image.relative()
entry = 0x434f580
show = {0x2c7542e, 0x2c75437, 0x2c7543c, 0x2c7554f, 0x2c7555b, 0x2c75586, 0x2c75431, 0x2c75561, 0x2c75564, 0x2c75567, 0x2c7556e,
        0x2c75574, 0x2c75577, 0x2c75589}
for start, end in [(0x2c75420, 0x2c75615), (entry, 0x434f65c)]:
    assert image.exact_fde(start) == (start, end)
    body = image.blob[image.offset(start):image.offset(start)+end-start]
    print(hex(start), hex(end), len(body), hashlib.sha256(body).hexdigest())
    code = {i.address: i for i in md.disasm(body, start)}
    assert sum(i.size for i in code.values()) == len(body)
    for a, i in code.items():
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.x86.X86_OP_IMM and i.operands[0].imm in code
        if a in show or start == entry:
            print(f"{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
        if a == 0x2c7556e:
            assert i.mnemonic == "call" and i.operands[0].mem.base == cs.x86.X86_REG_RIP
            slot = a + i.size + i.disp
            assert slot == 0x64e4ef0 and rel[slot] == entry
            print("relative", hex(slot), "->", hex(rel[slot]))
    if start != entry:
        assert show <= code.keys()

decimal, bounds = 0x6476a48, 0x64768d8
for addr in [decimal, bounds]:
    print(hex(addr), image.location(addr, rel))


class Lots(x.Machine):
    def step(self, row):
        if row.va in (0x434f641, 0x434f656):
            assert row.op == "calli" and self.address(row.a) == 0x64df830
            raise x.Panicked(self.regs[x.RDI])
        return super().step(row)

    def convert(self, token, amount, sz, wei):
        meta = x.HEAP_BASE
        table = meta + 0x100
        self.memory.write(meta + 0x20, 8, table)
        self.memory.write(meta + 0x28, 8, 2)
        self.memory.write(table + 0x158 + 0x48, 1, sz)
        self.memory.write(table + 0x158 + 0x49, 1, wei)
        try:
            return self.run(entry, {x.RDI: amount, x.RSI: token, x.RDX: meta})
        except x.Panicked as exc:
            return hex(exc.args[0])


m = Lots(image)
max64 = 2**64 - 1
for d in range(256):
    actual = m.convert(1, max64, 0, d)
    assert actual == (max64 // 10**d if d < 20 else hex(decimal)), (d, actual)
print("u64::MAX differences 0..19 returned; 20..255 decimal exit")
for args, expected in [((1, 10**19-1, 0, 19), 0), ((1, 10**19, 0, 19), 1),
                       ((1, 17, 2, 2), 17), ((1, 1, 2, 1), hex(decimal)),
                       ((2, 1, 0, 0), hex(bounds))]:
    actual = m.convert(*args)
    print(args, actual)
    assert actual == expected
assert m.seen <= code.keys()
print("helper instructions visited", len(m.seen), "/", len(code))
assert code[0x434f629].bytes[0] == 0x70
mutant = Lots(image, {0x434f629: 0x71})
changed = mutant.convert(1, max64, 0, 20)
assert changed == max64 // (10**20 & max64)
print("0x434f629 jo -> jno difference 20:", changed, "instead of", hex(decimal))
