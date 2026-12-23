"""Run from repository root. Only the independent Rust crate is executed."""
from hashlib import sha256
from pathlib import Path
from subprocess import run, PIPE, STDOUT
from tempfile import TemporaryDirectory
import shutil

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")

target = Path("artifacts/node/115/hl-node")
digest = sha256(target.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
bodies = [(0xf17850, 0x4d3e1a0, 365), (0xf2ba74, 0x4e44c00, 515),
          (0x1303734, 0x4e406f0, 669)]
code = {}
with target.open("rb") as f:
    elf = ELFFile(f)
    assert elf['e_machine'] == 'EM_X86_64' and elf.little_endian
    dwarf = elf.get_dwarf_info()
    s = dwarf.eh_frame_sec
    frames = CallFrameInfo(s.stream, s.size, s.address, dwarf.structs, for_eh_frame=True)
    text = elf.get_section_by_name(".text")
    for va, start, size in bodies:
        entry = frames._parse_entry_at(va - s.address)
        assert (entry["initial_location"], entry["address_range"]) == (start, size)
        pos = start - text['sh_addr']
        assert 0 <= pos <= text['sh_size'] - size
        f.seek(text['sh_offset'] + pos)
        raw = f.read(size)
        ins = {i.address: i for i in decoder.disasm(raw, start)}
        assert sum(i.size for i in ins.values()) == size
        edges = 0
        for i in ins.values():
            if i.group(cs.CS_GRP_JUMP):
                assert i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in ins
                edges += 1
            if i.mnemonic not in ("jmp", "ret", "ud2"):
                assert i.address + i.size in ins
        print(f"FDE {va:x} [{start:x},{start+size:x}) {len(ins)} insns {edges} jumps",
              sha256(raw).hexdigest())
        code.update(ins)

    cmp_call = code[0x4e44d21]
    assert cmp_call.mnemonic == "call" and cmp_call.operands[0].mem.base == cs.x86.X86_REG_RIP
    slot = cmp_call.address + cmp_call.size + cmp_call.disp
    rel = elf.get_section_by_name(".rela.dyn")
    sym = elf.get_section(rel["sh_link"])
    match = [r for r in rel.iter_relocations() if r["r_offset"] == slot]
    assert len(match) == 1 and match[0]["r_info_type"] == 6
    assert sym.get_symbol(match[0]["r_info_sym"]).name == "memcmp"
    print(f"GLOB_DAT {slot:x} memcmp")

for pc, dest in [(0x4d3e217, 0x4e44c00), (0x4d3e2df, 0x4e406f0),
                 (0x4e44c48, 0x5138730), (0x4e44da6, 0x57f54e0)]:
    assert code[pc].mnemonic == "call" and code[pc].operands[0].imm == dest

# The equality edge must reach the weight add block before height/child handling.
def equality_edge(i):
    return i.mnemonic == "je" and i.operands[0].imm == 0x4e44c60

edge = code[0x4e44d4b]
assert equality_edge(edge)
bad = bytearray(edge.bytes)
bad[1] ^= 1
mutant = next(decoder.disasm(bytes(bad), edge.address))
assert mutant.mnemonic == "jne" and not equality_edge(mutant)
print("rejected branch mutation", bad.hex(), mutant.mnemonic, mutant.op_str)

for lo, hi in [(0x4d3e217,0x4d3e24c), (0x4d3e2a2,0x4d3e2d3),
               (0x4d3e2df,0x4d3e305), (0x4e44c48,0x4e44c50),
               (0x4e44c60,0x4e44c80), (0x4e44cb6,0x4e44d61),
               (0x4e44d70,0x4e44d96), (0x4e44da6,0x4e44dab),
               (0x4e406f1,0x4e40706), (0x4e4075b,0x4e407e9),
               (0x4e40876,0x4e40890), (0x4e408b3,0x4e408bc)]:
    for pc, i in code.items():
        if lo <= pc < hi:
            print(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())

crate = Path("src/node115-stake-predicate")
print(run(["rustc", "+1.95.0", "-V"], stdout=PIPE, text=True, check=True).stdout.strip())
def test(path, out, *args):
    cmd = ["cargo", "+1.95.0", "test", "--offline", "--locked", "-j2",
           "--manifest-path", str(path / "Cargo.toml"), "--target-dir", str(out), *args]
    result = run(cmd, stdout=PIPE, stderr=STDOUT, text=True)
    print(result.stdout, end="")
    if path != crate:
        assert "test tree_first_equal_and_wide_tie ... FAILED" in result.stdout
        assert "left: Observation { selected_sum: 1," in result.stdout
        assert "right: Observation { selected_sum: 12297829382473034410," in result.stdout
    return result.returncode

assert test(crate, Path("work/stake04"), "--release", "--", "--test-threads=1") == 0
with TemporaryDirectory(dir="work") as tmp:
    copy = Path(tmp) / "mutant"
    copy.mkdir()
    for name in ("Cargo.toml", "Cargo.lock"):
        shutil.copy(crate / name, copy)
    for name in ("src", "tests"):
        shutil.copytree(crate / name, copy / name)
    source = copy / "src/tree_leaf.rs"
    original = source.read_text()
    assert original.count("candidate < key") == 1
    source.write_text(original.replace("candidate < key", "candidate <= key")
                      .replace("if keys.get(i)", "let i = i.saturating_sub(1);\n        if keys.get(i)"))
    print("last-equal Rust mutant (expected assertion failure)")
    assert test(copy, copy / "target", "--test", "tree_leaf", "tree_first_equal_and_wide_tie",
                "--", "--exact") == 101
print("PASS")
