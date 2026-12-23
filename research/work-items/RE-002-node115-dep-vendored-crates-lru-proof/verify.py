"""Static x86-64 comparison. Run from the checkout root via replay.sh."""
import hashlib
import json
import struct
import sys
from collections import deque
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
root = Path("research/work-items")
wave = Path(sys.argv[2])
node = Path("artifacts/node/115/hl-node")
sha = lambda data: hashlib.sha256(data).hexdigest()
blob = node.read_bytes()
assert sha(blob) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", sha(blob), "capstone", cs.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(node.open("rb"))
text = elf.get_section_by_name(".text")
frame = elf.get_section_by_name(".eh_frame")
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
peek, caller = 0x24a61a0, 0x2a436e0

inv = json.loads((root / "RE-002-node115-vendor-inventory/inventory.json").read_text())
prov = json.loads((root / "RE-002-build-provenance/provenance-115.json").read_text())
item, = [v for v in inv["vendored"] if v["directory"] == "lru"]
fact, = [f for f in prov["facts"] if f["key"] == "crate.z_vendor_dir"
         and f["value"]["dir"] == "lru"]
assert item["version_in_path"] is fact["value"]["version_in_path"] is None
assert item["source_files"] == ["src/lib.rs"]
path = b"z_vendor/lru/src/lib.rs"
assert blob.count(path) == fact["evidence"]["occurrences"] == 1
assert blob.index(path) == int(fact["evidence"]["file_offset"], 16) == 0x446eb5
print("0x446eb5", path.decode(), "version absent")


def body(fde, start, size):
    # Both selected CIEs use DW_EH_PE_pcrel | DW_EH_PE_sdata4.
    off = frame["sh_offset"] + fde - frame["sh_addr"]
    length, back, delta, extent = struct.unpack_from("<IIiI", blob, off)
    assert 12 <= length and fde + 4 - back in (0xca6ed8, 0x103d604)
    assert (fde + 8 + delta, extent) == (start, size)
    pos = start - text["sh_addr"]
    assert 0 <= pos <= text["sh_size"] - size
    pos += text["sh_offset"]
    data = blob[pos:pos + size]
    print("FDE", hex(fde), hex(start), size, sha(data))
    return data


target = body(0xd14cac, peek, 302)
native = body(0x116d098, caller, 1670)
record = json.loads((wave / "windows.json").read_text())["records"][33]
assert record["start"] == peek and record["crate_version"] == "0.16.3"
off = record["source_offset"]
archive = (wave / "bodies.bin").read_bytes()[off:off + 302]
obj = ELFFile(open(sys.argv[1], "rb"))
sections = list(obj.iter_sections())


def section(fragment):
    sec, = [s for s in sections if s.name.startswith(".text.") and fragment in s.name]
    rel = obj.get_section_by_name(".rela" + sec.name)
    return sec, list(rel.iter_relocations())


shared, relocs = section("4peek17h")
assert shared.data() == archive and sha(archive) == record["source_body_sha256"]
fields = [(r["r_offset"], r["r_info_type"], r["r_addend"]) for r in relocs]
assert fields == [(r["offset"], r["kind"], r["addend"]) for r in record["relocations"]]
diff = {i for i, (a, b) in enumerate(zip(archive, target)) if a != b}
assert diff == {i + j for i, _, _ in fields for j in range(4)}
print("peek object", sha(archive), "archive 302/302 ELF raw 270/302", fields)
wrappers = []
for name in ("8original", "9candidate"):
    sec, (rel,) = section(name + "17h")
    sym = obj.get_section_by_name(".symtab").get_symbol(rel["r_info_sym"])
    assert sections[sym["st_shndx"]].name == shared.name
    assert (rel["r_offset"], rel["r_info_type"], rel["r_addend"]) == (11, 4, -4)
    code = sec.data()
    assert len(code) == 56
    ins = {i.address: i for i in md.disasm(code, 0)}
    assert ins[10].mnemonic == "call" and ins[15].op_str == "rax, rax"
    assert ins[18].mnemonic == "je" and ins[18].operands[0].imm == 47
    assert code[47:49] == bytes.fromhex("c643") and code[50] == 5
    print(name, "shared peek PLT32 +11", code.hex())
    wrappers.append(code)
assert [i for i, pair in enumerate(zip(*wrappers)) if pair[0] != pair[1]] == [49]
assert [w[49] for w in wrappers] == [44, 20]


def verify(data):
    ins = list(md.disasm(data, caller))
    assert sum(i.size for i in ins) == len(data)
    by = {i.address: i for i in ins}
    todo, seen = deque([caller]), set()
    while todo:
        pc = todo.popleft()
        if pc in seen:
            continue
        seen.add(pc)
        i = by[pc]
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ("jmp", "ret", "ud2") and pc + i.size in by:
            todo.append(pc + i.size)
    calls = [k for k, i in enumerate(ins) if i.mnemonic == "call"
             and i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm == peek]
    assert [ins[k].address for k in calls] == [0x2a437fb, 0x2a4390c]
    assert by[caller + 17].op_str == "rbx, rdi"
    for n, k in enumerate(calls):
        assert ins[k].address in seen
        assert ins[k-2].op_str == "rdi, [r14 + 0x6b0]"
        assert ins[k-1].op_str == "rsi, qword ptr [rsp + 8]"
        assert (ins[k+1].mnemonic, ins[k+1].op_str) == ("test", "rax, rax")
        branch = ins[k+2+n]
        assert branch.mnemonic == "je"
        miss = by[branch.operands[0].imm]
        assert miss.mnemonic == "mov" and miss.operands[1].imm == 5
        assert miss.op_str == ("bpl, 5", "byte ptr [rsp + 8], 5")[n]
        hit = ins[k+3+n:k+12+2*n]
        loads = [(i.operands[1].mem.disp, i.operands[1].size) for i in hit
                 if len(i.operands) == 2 and i.operands[1].type == cs.CS_OP_MEM
                 and i.reg_name(i.operands[1].mem.base) == "rax"]
        assert loads == [(16, 4), (0, 16), (20, 1), (32, 16), (21, 16)]
        assert hit[4].mnemonic == "movzx" and hit[4].op_str.startswith(("ebp,", "ecx,")[n])
        if n:
            assert hit[5].op_str == "byte ptr [rsp + 8], cl"
            assert by[0x2a43a6a].op_str == "ebp, byte ptr [rsp + 8]"
    stores = [(i.operands[0].mem.disp, i.operands[0].size) for i in ins
              if 0x2a43c31 <= i.address < 0x2a43c62 and i.operands[0].type == cs.CS_OP_MEM
              and i.reg_name(i.operands[0].mem.base) == "rbx"]
    assert stores == [(16, 4), (0, 16), (20, 1), (21, 16), (32, 16)]
    assert by[0x2a43c46].op_str == "byte ptr [rbx + 0x14], bpl"
    return by


by = verify(native)
for pc in (0x2a437fb, 0x2a4390c, 0x2a43a32, 0x2a43a51, 0x2a43a6a, 0x2a43c46):
    print(hex(pc), by[pc].mnemonic, by[pc].op_str)
for pc in (0x2a437fb, 0x2a4390c, 0x2a43a32, 0x2a43a51, 0x2a43c46):
    damaged = bytearray(native)
    damaged[pc - caller + by[pc].size - 1] ^= 1
    try:
        verify(bytes(damaged))
    except AssertionError:
        print("rejected mutated instruction", hex(pc))
    else:
        raise RuntimeError("accepted corruption")
