"""Replay from repository root. Only independent Rust tests are executable."""
from hashlib import sha256
from pathlib import Path
from struct import unpack
from subprocess import check_call, check_output
from tempfile import TemporaryDirectory

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
packet = Path(__file__).resolve().parent
node = Path("artifacts/node/115/hl-node")
start = 0x1705900
table = 0x47e33c
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def digest(data):
    return sha256(data).hexdigest()


def section(path, name):
    with path.open("rb") as stream:
        return ELFFile(stream).get_section_by_name(name).data()


def compare(actual, expected):
    if actual != expected:
        raise ValueError("body mismatch")


def show(ins):
    print(f"{ins.address:x} {ins.bytes.hex()} {ins.mnemonic} {ins.op_str}".rstrip())


print(check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
print(check_output(["ld", "-v"], text=True).strip(), "capstone", cs.__version__)
print("source", digest(Path("src/node115-evm-rpc-field-identifier-expecting/buffered_code.rs").read_bytes()))
with TemporaryDirectory(dir="work") as tmp:
    work = Path(tmp)
    options = ["--locked", "--offline", "-j2", "--release", "--manifest-path",
               packet / "Cargo.toml", "--target-dir", work]
    check_call(["cargo", "+1.95.0", "rustc", *options, "--lib", "--",
                "-Crelocation-model=pie", "--emit=obj"])
    obj, = work.glob("release/deps/rpc08-*.o")
    with obj.open("rb") as stream:
        elf = ELFFile(stream)
        sec, = [s for s in elf.iter_sections() if s.name.startswith(".text.") and "6decode17" in s.name]
        raw = sec.data()
        symbols = elf.get_section_by_name(".symtab")

        def refs(name):
            for r in elf.get_section_by_name(".rela" + name).iter_relocations():
                sym = symbols.get_symbol(r["r_info_sym"])
                yield (r["r_offset"], r["r_info_type"], r["r_addend"],
                       sym.name or elf.get_section(sym["st_shndx"]).name)

        reloc = list(refs(sec.name))
        for row in reloc:
            print("reloc", *row)
        assert [r[:3] for r in reloc] == [(22, 2, -4), (138, 2, -4), (160, 9, -4),
                                          (169, 2, -4), (188, 4, -4)]
        assert "invalid_value" in reloc[2][3] and "invalid_type" in reloc[4][3]
        visitor = reloc[1][3]
        assert visitor == reloc[3][3]
        method, = refs(visitor)
        assert method[:3] == (24, 1, 0)
        thunk, = refs(method[3])
        assert "i32" in thunk[3] and "expecting" in thunk[3]
        print("visitor", thunk[3])

    def link(script):
        out = work / "image"
        check_call(["ld", "--unresolved-symbols=ignore-all", "-T", script, obj, "-o", out])
        return section(out, ".code"), section(out, ".table")

    script = packet / "layout.ld"
    built, jumps = link(script)
    shifted = work / "shift.ld"
    shifted.write_text(script.read_text().replace("0x64e08e0", "0x64e0910"))
    wrong, _ = link(shifted)

with node.open("rb") as stream:
    h = sha256()
    for chunk in iter(lambda: stream.read(1 << 20), b""):
        h.update(chunk)
    print("node", h.hexdigest())
    assert h.hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    target = ELFFile(stream)

    def read(va, n):
        offset, = target.address_offsets(va, n)
        stream.seek(offset)
        data = stream.read(n)
        assert len(data) == n
        return data

    fde = 0xcc8ff4
    size, back, delta, length = unpack("<IIiI", read(fde, 16))
    cie = fde + 4 - back
    assert read(cie + 4, 13) == bytes.fromhex("00000000017a5200017810011b")
    assert (size, fde + 8 + delta, length) == (40, start, 212)
    print("FDE", hex(fde), hex(start), hex(start + length), length)
    body = read(start, length)
    compare(built, body)
    compare(jumps, read(table, 32))
    assert len(raw) == length
    print("object equal", sum(a == b for a, b in zip(raw, body)), "linked equal", length, digest(built))
    print("table", jumps.hex())
    for addr in (0x16fe9b7, 0x16fec0f):
        ins, = md.disasm(read(addr, 5), addr)
        assert ins.mnemonic == "call" and ins.operands[0].imm == start
        show(ins)
    slots = {r["r_offset"]: r["r_addend"] for r in target.get_section_by_name(".rela.dyn").iter_relocations()
             if r["r_info_type"] == 8 and r["r_offset"] in (0x640bed8, 0x64e0910)}
    assert slots == {0x640bed8: 0x16f0f90, 0x64e0910: 0x5c54c30}
    print("RELATIVE", [(hex(k), hex(v)) for k, v in sorted(slots.items())])
    assert unpack("<3Q", read(0x640bec0, 24)) == (0, 0, 1)

instructions = {i.address: i for i in md.disasm(body, start)}
assert sum(i.size for i in instructions.values()) == length
cases = [table + d for d in unpack("<8i", jumps)]
print("cases", *map(hex, cases))
pending, seen = [start], set()
while pending:
    pc = pending.pop()
    if pc in seen:
        continue
    seen.add(pc)
    i = instructions[pc]
    if i.group(cs.CS_GRP_JUMP):
        if i.operands[0].type == cs.CS_OP_IMM:
            pending.append(i.operands[0].imm)
        else:
            assert pc == 0x1705921 and i.op_str == "rax"
            pending.extend(cases)
    if i.mnemonic not in ("jmp", "ret"):
        pending.append(pc + i.size)
assert seen == instructions.keys()
for i in instructions.values():
    show(i)
print("reachable", len(seen))
assert body[0x42] == 0x76
damaged = bytearray(body)
damaged[0x42] = 0x72  # jbe -> jb at unsigned maximum
for label, candidate in [("exclusive limit", damaged), ("GOT +48", wrong)]:
    try:
        compare(candidate, body)
    except ValueError:
        print("rejected", label, [i for i, (a, b) in enumerate(zip(candidate, body)) if a != b])
    else:
        raise AssertionError(label)
compare(built, (packet / "linked.bin").read_bytes())
