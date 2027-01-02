"""Static ELF comparison plus tests of independently built Rust only."""
import hashlib
import io
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records

SRC = Path("src/node115-perp-tier-selector")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ENTRY, END = 0x3c41fd0, 0x3c42125
RESOLVE, SEARCH = 0x3c43150, 0x4556c50
CALL, SLOT = 0x3c42015, 0x64e6dc0
RUST = ["rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=on"]


def run(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True)


def digest(b):
    return hashlib.sha256(b).hexdigest()


def build(tmp):
    version = run("rustc", "+1.95.0", "-vV").splitlines()
    assert "host: x86_64-unknown-linux-gnu" in version
    print(version[0], version[-1], "capstone", cs.__version__, "pyelftools", elftools.__version__)
    run(*RUST, "--crate-type=rlib", SRC/"tier_meta.rs", "--out-dir", tmp)
    lib = tmp/"libtier_meta.rlib"
    args = [*RUST, SRC/"asset_tier.rs", "--extern", f"tier_meta={lib}"]
    obj = tmp/"reader.o"
    run(*args, "--crate-type=lib", "--emit=obj", "-o", obj)
    run(*args, "--test", "-o", tmp/"test")
    test_log = run(tmp/"test", "--test-threads=1")
    assert "3 passed; 0 failed" in test_log
    for line in test_log.splitlines():
        if line.startswith("test tests::"):
            print(line)
    elf = ELFFile(io.BytesIO(obj.read_bytes()))
    symbols = elf.get_section_by_name(".symtab")
    reader, = [s for s in symbols.iter_symbols() if "9read_tier17h" in s.name]
    section = elf.get_section(reader["st_shndx"])
    code = section.data()
    assert reader["st_value"] == 0 and reader["st_size"] == len(code) == END-ENTRY
    rela, = [s for s in elf.iter_sections() if s["sh_type"] == "SHT_RELA"
             and s["sh_info"] == reader["st_shndx"]]
    field, = rela.iter_relocations()
    name = elf.get_section(rela["sh_link"]).get_symbol(field["r_info_sym"]).name
    assert name.startswith("_ZN9tier_meta19resolve_asset_table17h")
    assert (field["r_offset"], field["r_info_type"], field["r_addend"]) == (71, 9, -4)
    assert code[71:75] == bytes(4)
    print("rustc", reader.name, digest(code), code.hex())
    print("+71 R_X86_64_GOTPCREL", name, "-4")
    definition, = [l for l in run("nm", "-S", "--defined-only", lib).splitlines()
                   if l.endswith(" T " + name)]
    print("connected helper length", int(definition.split()[1], 16), "target 420")
    return code


def compare(code, target, destination):
    if len(code) != 341 or len(target) != 341:
        raise ValueError("extent mismatch")
    if code[:71] != target[:71] or code[75:] != target[75:]:
        raise ValueError("non-relocation bytes")
    slot = CALL + 6 + struct.unpack_from("<i", target, 71)[0]
    if slot != SLOT or destination != RESOLVE:
        raise ValueError("resolver binding")


def replay():
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    assert digest(data) == SHA
    print("RE-004 #3908 node115", SHA)
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name(".text")
    offset = text["sh_addr"] - text["sh_offset"]
    _, records = eh_frame_records(data)
    ranges = {r["start"]: r for r in records}
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True

    def body(start, end):
        r = ranges[start]
        assert r["end"] == end and text["sh_addr"] <= start < end <= text["sh_addr"] + text["sh_size"]
        b = data[start-offset:end-offset]
        print(f'FDE {r["fde"]:#x} CIE {r["cie"]:#x} {start:#x}..{end:#x}', digest(b))
        return b

    def show(i):
        print(f"{i.address:#x}", i.bytes.hex(), i.mnemonic, i.op_str)

    def got(i):
        assert i.mnemonic == "call" and i.operands[0].mem.base == cs.x86.X86_REG_RIP
        return i.address + i.size + i.disp

    slots = {}
    rela = elf.get_section_by_name(".rela.dyn").data()
    for va, info, addend in struct.iter_unpack("<QQq", rela):
        if va in (SLOT, 0x64e6b78):
            assert info == 8 and va not in slots
            slots[va] = addend
            print(f"RELATIVE {va:#x} -> {addend:#x}")
    assert slots[0x64e6b78] == ENTRY
    peer = body(0x538cd30, 0x5397b4d)
    peer_ins = {i.address:i for i in md.disasm(peer, 0x538cd30) if 0x5392890 <= i.address <= 0x53928a5}
    assert got(peer_ins[0x5392890]) == 0x64e6b78
    for i in peer_ins.values():
        show(i)
    resolver = body(RESOLVE, 0x3c432f4)
    body(SEARCH, 0x4556d6b)
    helper = {i.address:i for i in md.disasm(resolver, RESOLVE)}
    assert helper[0x3c4322c].operands[0].imm == SEARCH
    for a in (0x3c4315d, 0x3c4322c, 0x3c43289):
        show(helper[a])

    target = body(ENTRY, END)
    ins = {i.address:i for i in md.disasm(target, ENTRY)}
    assert sum(i.size for i in ins.values()) == len(target)
    seen, todo = set(), [ENTRY]
    while todo:
        a = todo.pop()
        if a in seen:
            continue
        seen.add(a)
        i = ins[a]
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.x86.X86_OP_IMM
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ("ret", "jmp"):
            todo.append(a+i.size)
    assert all(i.mnemonic == "nop" for a,i in ins.items() if a not in seen)
    assert [i.address for i in ins.values() if i.mnemonic == "call"] == [CALL]
    assert got(ins[CALL]) == SLOT
    print("CFG reachable starts", len(seen), "decoded", len(ins))
    for a in (0x3c41fef, 0x3c41ffc, 0x3c4200e, CALL, 0x3c4201b, 0x3c42033,
              0x3c42060, 0x3c420be, 0x3c420ca, 0x3c420ce, 0x3c420d4,
              0x3c420ef, 0x3c420fb, 0x3c42101, 0x3c42103, 0x3c42106):
        show(ins[a])
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as d:
        code = build(Path(d))
    compare(code, target, slots[SLOT])
    diff = [i for i,(x,y) in enumerate(zip(code,target)) if x != y]
    print("raw equal", len(code)-len(diff), "/", len(code), "diff", diff,
          "target operand", target[71:75].hex(), "outside field 337/337")
    for label, pos, dest, reason in [
        ("empty deque fallback", 0x3c42102-ENTRY, RESOLVE, "non-relocation bytes"),
        ("call displacement", 71, RESOLVE, "resolver binding"),
        ("wrong RELATIVE addend", None, SEARCH, "resolver binding"),
    ]:
        corrupt = bytearray(target)
        if pos is not None:
            corrupt[pos] ^= 1
        try:
            compare(code, corrupt, dest)
        except ValueError as exc:
            assert str(exc) == reason
            print("rejected", label, reason)
        else:
            raise AssertionError(label)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    replay()
