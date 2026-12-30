"""Static #115 Signature sequence proof. Run from repository root with python3."""
import hashlib
import json
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
sha = lambda x: hashlib.sha256(x).hexdigest()
node = Path("artifacts/node/115/hl-node")
assert sha(node.read_bytes()) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", sha(node.read_bytes()), "capstone", cs.__version__)
elf = ELFFile(node.open("rb"))
sections = {}
for name in (".text", ".rodata", ".data.rel.ro", ".eh_frame"):
    sec = elf.get_section_by_name(name)
    sections[name] = sec["sh_addr"], sec.data()


def read(name, addr, size):
    base, data = sections[name]
    i = addr - base
    assert 0 <= i <= len(data) - size
    return data[i:i+size]


rela = elf.get_section_by_name(".rela.dyn")
dynsym = elf.get_section(rela["sh_link"])
rels = {a: (info, val) for a, info, val in struct.iter_unpack("<QQq", rela.data())}
rows = {w["start"]: w for w in json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())["windows"]
        if w["target"] == "node115"}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
items = Path("research/work-items")
content = items / "RE-002-node115-deps-wave-content"
alt = items / "RE-010-alt-action-deserializers"
serde = json.loads((content / "census.json").read_bytes())
action = json.loads((alt / "comparison.json").read_bytes())


def body(addr, fde, label):
    _, cie, delta, length = struct.unpack("<IIiI", read(".eh_frame", fde, 16))
    assert fde + 8 + delta == addr and fde + 4 - cie in (0xca6ed8, 0x103d604)
    raw = read(".text", addr, length)
    w = rows[addr]
    assert label in w["label"] and w["end"] == addr + length
    assert sha(raw) == w["target_body_sha256"]
    ins = {i.address: i for i in md.disasm(raw, addr)}
    assert sum(i.size for i in ins.values()) == length
    if length in (4276, 251):
        packet, census = (content, serde) if length == 4276 else (alt, action)
        rec = next(r for r in census["records"] if r["start"] == addr)
        src = rec if packet == content else census["sources"][rec["source"]]
        with (packet / "bodies.bin").open("rb") as f:
            f.seek(src["source_offset"])
            obj = f.read(length)
        assert sha(obj) == src["source_body_sha256"]
        mask = {r["offset"]+j for r in src["relocations"] for j in range(r["width"])}
        diff = {j for j in range(length) if raw[j] != obj[j]}
        assert diff <= mask and length-len(diff) == w["raw_equal_bytes"]
        print(f"FDE {fde:#x} {addr:#x} size={length} raw_diff={len(diff)} relocation_bytes={len(mask)} outside=0")
        fields = []
        for r in src["relocations"]:
            j = r["offset"]
            if length == 251 or any(i.mnemonic == "call" and i.address+1 == addr+j
                                    and target(i) in (0x41fa8a0, 0x57c19d0, 0x396e260, 0x56955e0)
                                    for i in ins.values()):
                fields.append(f"+{j:x}/type{r['kind']}:{obj[j:j+4].hex()}>{raw[j:j+4].hex()}")
        print("object>ELF", *fields)
    return ins


def target(i):
    op = i.operands[-1]
    if op.type == X86_OP_IMM:
        return op.imm
    assert op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP
    return i.address + i.size + op.mem.disp


def location(addr, table):
    info, ptr = table[addr]
    zero, n, line, column = struct.unpack("<QQII", read(".data.rel.ro", addr, 24))
    assert (info, zero, n, line, column) == (8, 0, 64, 97, 2), "location layout"
    assert read(".rodata", ptr, n).endswith(b"/primitive-types/src/lib.rs"), "location path"
    path = Path("src/node115-risk-outcome-rmp/vendor/primitive-types-0.12.2/src/lib.rs")
    assert path.read_text(encoding="utf-8").splitlines()[line-1][column-1:] == "impl_uint_serde!(U256, 4);"
    return ptr


def at(ins, start, count):
    block = []
    for _ in range(count):
        i = ins[start]
        block.append(i)
        start += i.size
    return block


def check_copy(ins, guard, loc, offset):
    # Unsigned width guard and the pointer calculation on its fallthrough edge.
    cmp, branch, zero, hi, lo, sub, add, src, dst, call = at(ins, guard, 10)
    assert (cmp.mnemonic, cmp.op_str, branch.mnemonic) == ("cmp", "rdx, 0x21", "jae")
    assert zero.mnemonic == "xorps" and zero.op_str == "xmm0, xmm0"
    assert hi.mnemonic == lo.mnemonic == "movaps"
    assert hi.operands[0].mem.disp == lo.operands[0].mem.disp + 16
    assert all(i.reg_name(i.operands[0].mem.base) == "rsp" and
               i.reg_name(i.operands[1].reg) == "xmm0" for i in (hi, lo))
    assert lo.operands[0].mem.disp == offset
    assert sub.mnemonic == "sub" and add.mnemonic == "add"
    reg = sub.op_str.split(",")[0]
    assert sub.op_str == reg+", rdx" and add.op_str == reg+", 0x20"
    assert src.mnemonic == "lea" and dst.mnemonic == "mov" and dst.op_str == "rdi, "+reg
    assert call.mnemonic == "call" and target(call) == 0x64df508
    info, addend = rels[target(call)]
    assert info & 0xffffffff == 6 and addend == 0
    assert dynsym.get_symbol(info >> 32).name == "memcpy"
    lea, size, limit, clear, fail = at(ins, target(branch), 5)
    assert lea.mnemonic == "lea" and target(lea) == loc
    assert [i.op_str for i in (size, limit, clear)] == ["rsi, rdx", "edx, 0x20", "edi, edi"]
    assert fail.mnemonic == "call" and rels[target(fail)] == (8, 0x16817e0)
    assert "slice_index_fail" in rows[0x16817e0]["label"]
    return call.address + call.size


def path(ins, start, end, taken):
    # Only explicit branch edges or fallthrough, stopping before end.
    seen = set()
    while start != end:
        assert start not in seen
        seen.add(start)
        i = ins[start]
        yield i
        start += i.size
        if i.group(cs.CS_GRP_JUMP):
            assert target(i) in ins
            if i.mnemonic == "jmp" or i.address in taken:
                start = target(i)
    assert taken <= seen


def lanes(seq, base, source, summaries):
    # Propagate byte origins through scalar and SIMD spills. Calls kill volatile registers.
    slots = {("rsp", base+j): source+str(j) for j in range(32)}
    regs = {}

    def mem(i, op):
        assert not op.mem.index
        return [(i.reg_name(op.mem.base), op.mem.disp+j) for j in range(op.size)]

    for i in seq:
        ops = i.operands
        if i.mnemonic == "call":
            regs = {k:v for k,v in regs.items() if k in ("r12", "rbp", "rbx", "r14", "r15", "r13")}
            slots.update(summaries[target(i)])
        elif i.mnemonic == "bswap":
            regs[i.op_str] = regs[i.op_str][::-1]
        elif i.mnemonic in ("mov", "movzx", "movups", "movaps"):
            dst, src = ops
            data = [None]*src.size
            if src.type == X86_OP_MEM:
                data = [slots.get(k) for k in mem(i, src)]
            if src.type == X86_OP_REG:
                data = regs.get(i.reg_name(src.reg), data)
            if dst.type == X86_OP_REG:
                name = i.reg_name(dst.reg)
                regs[name] = data
                if name == "eax":
                    regs["al"] = data[:1]
            else:
                slots.update(zip(mem(i, dst), data))
        else:
            assert i.mnemonic in ("lea", "test", "cmp", "je", "jne", "jmp", "xor")
            if i.mnemonic in ("lea", "xor"):
                regs.pop(i.reg_name(ops[0].reg), None)
    return slots


def widths():
    # Compare concrete test-only child values with the two static provenance maps.
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        driver = Path(tmp) / "widths"
        subprocess.run(["rustc", "+1.95.0", "--edition=2021", Path(__file__).with_name("widths.rs"),
                        "-o", driver], check=True)
        lines = subprocess.check_output([driver], text=True).splitlines()
    assert len(lines) == 33
    return list(map(bytes.fromhex, lines))


samples = widths()


def prove(a, af, u, uf, visitor, vf, byte, bf, drop, df, loc):
    caller = body(a, af, "deserialize_struct")
    child = body(u, uf, "Deserialize for U256")
    body(visitor, vf, "deserialize_str")
    body(byte, bf, "for$u20$u8")
    body(drop, df, "IntoIter")
    p = lambda x: a + x - 0x39dda60
    q = lambda x: u + x - 0x41fa8a0
    # Confirm sequence entry, the empty case and the Expected &str fat pointer.
    assert caller[p(0x39dda77)].op_str == "edx, 0x14"
    assert caller[p(0x39dda83)].mnemonic == "je" and target(caller[p(0x39dda83)]) == p(0x39de062)
    assert target(caller[p(0x39de099)]) == p(0x39de0b0)
    fat = target(caller[p(0x39de0b6)])
    kind, name = rels[fat]
    _, n = struct.unpack("<QQ", read(".data.rel.ro", fat, 16))
    assert kind == 8 and read(".rodata", name, n) == b"struct Signature with 3 elements"
    assert [read(".rodata", target(caller[p(x)]), 1) for x in
            (0x39de3bb, 0x39de123, 0x39de49d)] == [b"r", b"s", b"v"]
    print(f"Expected {fat:#x}->{name:#x}/{n} Signature; Location {loc:#x}->{location(loc, rels):#x}:97:2")
    r_start = check_copy(caller, p(0x39de2bc), loc, 16)
    s_start = check_copy(child, q(0x41fa8f0), loc, 0)
    assert caller[p(0x39dda71)].op_str == "r13, rdi" and child[u+7].op_str == "rbx, rdi"
    assert caller[p(0x39de066)].op_str == "r14, qword ptr [rsi + 0x10]"
    assert caller[p(0x39de06a)].op_str == "rbx, qword ptr [rsi + 0x18]"
    first = list(path(caller, a, r_start, {p(0x39dda83), p(0x39de0aa)}))
    second = list(path(child, u, s_start, set()))
    for route, dest, source in [(first, "r12, [rsp + 0x10]", "rsi, [rsp + 0x90]"),
                                (second, "r14, rsp", "rsi, [rsp + 0x40]")]:
        assert [target(i) for i in route if i.mnemonic == "call"] == [visitor, 0x64df508]
        assert dest in [i.op_str for i in route] and route[-3].op_str == source
        assert route[-12].mnemonic == "jne" and route[-13].operands[-1].imm == 9
    inner = list(path(child, s_start, q(0x41fa976), set()))
    assert inner[-2].op_str == "eax, eax" and child[q(0x41fa976)].op_str == "qword ptr [rbx], rax"
    s = lanes(inner, 0, "s", {})
    result = {("rsp", 16+j): s["rbx", j] for j in range(8,40)}
    outer = list(path(caller, r_start, p(0x39de691), {p(0x39de390), p(0x39de7c8)}))
    assert [target(i) for i in outer if i.mnemonic == "call"] == [u, byte, drop]
    assert [caller[p(x)].op_str for x in (0x39de317, 0x39de35e, 0x39de363, 0x39de38a,
                                           0x39de717, 0x39de745, 0x39de767, 0x39de7c4, 0x39de57f)] == [
        "eax, byte ptr [r14 + 0x20]", "rdi, [rsp + 0x10]", "rsi, [rsp + 0x90]",
        "qword ptr [rsp + 0x10], 0", "eax, byte ptr [r14 + 0x40]", "rdi, [rsp + 0x90]",
        "cl, 9", "rbx, 3", "qword ptr [r13], 0"]
    assert target(caller[p(0x39de390)]) == p(0x39de6ff)
    err = list(path(caller, p(0x39de396), p(0x39de0d1), set()))
    assert err[-1].op_str == "qword ptr [r13], 1" and all(i.mnemonic != "call" for i in err)
    def check_result(payload):
        out = lanes(outer, 16, "r", {u:payload, byte:{("rsp", 145):"v"}, drop:{}})
        actual = [out["r13", j] for j in range(8,73)]
        assert actual == [k+str(j) for k in "rs" for j in reversed(range(32))]+["v"], "lane order"
        for n, sample in enumerate(samples):
            padded = bytes(32-n) + bytes(range(1, n+1))
            for start in (0, 32):
                assert bytes(padded[int(x[1:])] for x in actual[start:start+32]) == sample
    check_result(result)
    print("alt_u256 From<&[u8]> widths 0..32 matched both fields")
    print(f"calls r={p(0x39de2a3):#x}->str {visitor:#x} s={p(0x39de36b):#x}->{u:#x}->{visitor:#x} v->{byte:#x} drop->{drop:#x}")
    print("result +8 r[31..0] +40 s[31..0] +72 v; s Err -> tag 1 before v")
    # Corrupt the actual extracted RELATIVE addend in a private data copy.
    bad_rela = bytearray(struct.pack("<QQq", loc, *rels[loc]))
    bad_rela[16] ^= 1
    field, info, ptr = struct.unpack("<QQq", bad_rela)
    broken = result.copy()
    broken["rsp",24], broken["rsp",32] = broken["rsp",32], broken["rsp",24]
    for test, why in [(lambda: check_result(broken), "lane order"),
                      (lambda: location(loc, {field:(info, ptr)}), "location path")]:
        try:
            test()
        except AssertionError as e:
            assert str(e) == why
            print("rejected:", why)
        else:
            raise RuntimeError("corruption accepted")


prove(0x39dda60, 0x1230b08, 0x41fa8a0, 0xe87ee0, 0x396e260, 0x122c76c,
      0x3b67ac0, 0x123ce34, 0x3d63760, 0x125e43c, 0x6483b40)
prove(0x573c490, 0x1370458, 0x57c19d0, 0xf9231c, 0x56955e0, 0x136c6f4,
      0x57ae820, 0x13751bc, 0x59d1370, 0x139ce10, 0x64b08b0)
