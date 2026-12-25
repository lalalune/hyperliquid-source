"""Static #115 branch proof and native, independent Rust checks. Run at repo root."""
import hashlib
import io
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile
from elftools.elf.descriptions import describe_reloc_type

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records

if not __debug__:
    raise SystemExit("Run without -O")
SRC = Path("src/node115-evm-scaled-precompile-selector")
PACKET = Path(__file__).resolve().parent
BASE = 0x2a6ab20
END = 0x2a6b79d
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def decode(raw, start):
    ins = {i.address: i for i in MD.disasm(raw, start)}
    assert sum(i.size for i in ins.values()) == len(raw)
    return ins


def show(ins, lo, hi):
    for pc, i in ins.items():
        if lo <= pc < hi:
            print(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


def conditions(ins, sites, destinations):
    result = []
    for pc, dest in zip(sites, destinations, strict=True):
        i = ins[pc]
        assert i.operands[0].imm == dest and dest in ins
        result.append(i.mnemonic)
    assert result == ["jae", "jb", "ja"], "borrow predicates"
    return result


def layout(ins, sites):
    # Recover pointer and length offsets relative to the borrow word, independent
    # of the outer allocation header and the compiler's base register choice.
    load, limit, store, length, pointer, restore = (ins[pc] for pc in sites)
    assert [i.mnemonic for i in (load, limit, store, length, pointer, restore)] == [
        "mov", "movabs", "mov", "cmp", "add", "mov"]
    assert limit.operands[1].imm == (1 << 63) - 1
    counter = load.operands[1].mem
    write = store.operands[0].mem
    assert (write.base, write.disp) == (counter.base, counter.disp)
    assert restore.operands[1].reg == load.operands[0].reg
    fields = [i.operands[1].mem for i in (pointer, length)]
    assert all(f.base == counter.base and not f.index for f in fields)
    offsets = [f.disp - counter.disp for f in fields]
    print("buffer pointer and length from counter", offsets)
    return offsets


def release(ins):
    # Each callback exit tests direct || rejected. Branch polarity differs.
    for pc, branch in [(0x2a6b0d2, "je"), (0x2a6b143, "jne"), (0x2a6b6ed, "jne")]:
        for mnemonic, operands in [("test", "r13, r13"), ("setne", "dl"), ("or", "dl, bpl")]:
            i = ins[pc]
            assert (i.mnemonic, i.op_str) == (mnemonic, operands)
            pc += i.size
        i = ins[pc]
        assert i.mnemonic == branch
        taken, fall = i.operands[0].imm, pc + i.size
        if ins[fall].mnemonic == "jmp":
            fall = ins[fall].operands[0].imm
        held, skipped = (taken, fall) if branch == "je" else (fall, taken)
        assert held == 0x2a6b14e and skipped == 0x2a6b0dd
    assert (ins[held].mnemonic, ins[held].op_str) == ("dec", "qword ptr [r15]")
    assert ins[0x2a6ad05].op_str == "r15, [rax + 0x10]"
    assert ins[0x2a6b046].op_str == "qword ptr [r15], rdx"
    print("normal, zero-word and overflow release edges checked")


def target():
    data = Path("artifacts/node/115/hl-node").read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    print("node115", digest, "capstone", capstone.__version__)
    _, fdes = eh_frame_records(data)
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name(".text")

    def code(lo, hi):
        assert [r["end"] for r in fdes if r["start"] == lo] == [hi]
        off = lo - text["sh_addr"]
        assert 0 <= off and off + hi - lo <= text["sh_size"]
        pos = text["sh_offset"] + off
        raw = data[pos:pos + hi - lo]
        print(f"FDE {lo:x}..{hi:x}", len(raw), hashlib.sha256(raw).hexdigest())
        return raw

    raw = code(BASE, END)
    ins = decode(raw, BASE)
    frame = decode(code(0x29837a0, 0x298632d), 0x29837a0)
    edge = frame[0x2984373]
    assert edge.mnemonic == "call" and edge.operands[0].imm == BASE
    show(frame, edge.address, edge.address + edge.size)
    slots = {}
    for pc, addr, end in [(0x2a6ab70, 0x46a0eb0, 0x46a0fa1),
                          (0x2a6b6b9, 0x1680ba0, 0x1680bcf)]:
        code(addr, end)
        i = ins[pc]
        assert i.mnemonic == "call" and i.operands[0].mem.base == capstone.x86.X86_REG_RIP
        slots[pc + i.size + i.operands[0].mem.disp] = addr
    rela = elf.get_section_by_name(".rela.dyn").data()
    hits = [(a, t, v) for a, t, v in struct.iter_unpack("<QQq", rela) if a in slots]
    assert sorted(hits) == sorted((a, 8, v) for a, v in slots.items())
    for slot, _, value in hits:
        print(f"R_X86_64_RELATIVE {slot:x} -> {value:x}")
    for lo, hi in [(BASE, 0x2a6ab9d), (0x2a6acde, 0x2a6ad35),
                   (0x2a6b046, 0x2a6b0e9), (0x2a6b123, 0x2a6b15d),
                   (0x2a6b6b2, 0x2a6b6bf), (0x2a6b6e6, 0x2a6b701)]:
        assert lo in ins and hi in ins
        show(ins, lo, hi)
        for pc, i in ins.items():
            if lo <= pc < hi and i.group(capstone.CS_GRP_JUMP):
                assert i.operands[0].imm in ins
    sites = [0x2a6acfb, 0x2a6ad17, 0x2a6ad21]
    dests = [0x2a6b6b2, 0x2a6b046, 0x2a6b046]
    predicates = conditions(ins, sites, dests)
    # Corrupt a private input copy after authentication. Keep the destination
    # fixed so that only the inclusive/exclusive predicate can reject it.
    bad = bytearray(raw)
    idx = sites[-1] - BASE + 1
    assert bad[idx] == 0x87
    bad[idx] = 0x83
    try:
        conditions(decode(bad, BASE), sites, dests)
    except AssertionError as err:
        assert str(err) == "borrow predicates"
        print("rejected end > len changed to end >= len")
    else:
        raise AssertionError("accepted corrupt range check")
    release(ins)
    offsets = layout(ins, [0x2a6acea, 0x2a6acee, 0x2a6ad0d, 0x2a6ad1d, 0x2a6ad27, 0x2a6b046])
    return predicates, offsets


def rust(tmp, predicates, offsets):
    def run(*args):
        print("$", " ".join(str(a).replace(str(tmp), "TMP") for a in args))
        return subprocess.check_output(args, text=True)

    print(run("rustc", "+1.95.0", "-V").strip())
    results = run("cargo", "+1.95.0", "test", "--release", "--offline", "--locked",
                  "-j2", "--manifest-path", SRC / "Cargo.toml", "--target-dir", tmp,
                  "--", "--test-threads=1")
    for line in results.splitlines():
        if line.startswith("test ") and " ... " in line:
            print(line)
    assert results.count(" ... ok") == 7
    lib, = (tmp / "release/deps").glob("libnode115_evm_scaled_precompile_selector-*.rlib")
    obj = tmp / "call.o"
    run("rustc", "+1.95.0", "--edition=2021", "--crate-type=lib", "-Copt-level=3",
        "--extern", "node115_evm_scaled_precompile_selector=" + str(lib),
        "--emit=obj", "-o", obj, SRC / "scaled_call.rs")
    elf = ELFFile(io.BytesIO(obj.read_bytes()))
    sym, = (s for s in elf.get_section_by_name(".symtab").iter_symbols()
            if s["st_info"]["type"] == "STT_FUNC" and "shared_input" in s.name)
    section = elf.get_section(sym["st_shndx"])
    assert sym["st_value"] == 0 and sym["st_size"] == section.data_size
    ins = decode(section.data(), 0)
    print(sym.name, section.data_size)
    show(ins, 0, section.data_size)
    rel = elf.get_section_by_name(".rela" + section.name)
    symbols = elf.get_section(rel["sh_link"])
    names = {}
    for r in rel.iter_relocations():
        s = symbols.get_symbol(r["r_info_sym"])
        name = s.name or elf.get_section(s["st_shndx"]).name
        kind = describe_reloc_type(r["r_info_type"], elf)
        names[r["r_offset"]] = (kind, name)
        print(hex(r["r_offset"]), kind, name, r["r_addend"])
    assert names[0x50][0] == "R_X86_64_GOTPCREL"
    assert names[0x50][1].endswith("panic_already_mutably_borrowed")
    assert conditions(ins, [0x10, 0x1f, 0x25], [0x46, 0x3a, 0x3a]) == predicates
    assert layout(ins, [0, 3, 0x16, 0x21, 0x27, 0x3a]) == offsets == [16, 24]
    print("matched borrow guard, underflow and end predicates")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="work") as directory:
        rust(Path(directory), *target())
