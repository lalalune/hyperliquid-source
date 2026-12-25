"""From repo root, python3 path/to/verify.py (offline, no node execution)."""
import bisect
import csv
import hashlib
import re
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
packet = Path(__file__).resolve().parent
old = packet.parent / "RE-002-node115-rust-nybbles-bindings"
node = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(node.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest, "capstone", cs.__version__, "elftools", elftools.__version__)
elf = ELFFile(node.open("rb"))
text = elf.get_section_by_name(".text")
base = text["sh_addr"]
code = text.data()
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(va, n):
    off, = elf.address_offsets(va, n)
    elf.stream.seek(off)
    return elf.stream.read(n)


def rows(path):
    with path.open() as stream:
        yield from csv.DictReader(stream, delimiter="\t")


frames = {}
for row in rows(Path("work/index/node-115-fde.tsv")):
    frames[int(row["start_va"], 16)] = (int(row["end_va"], 16), int(row["fde_va"], 16))
starts = sorted(frames)


def frame(pc):
    a = starts[bisect.bisect_right(starts, pc)-1]
    z, f = frames[a]
    # #115 .eh_frame pcrel sdata4 initial_location, udata4 extent
    delta, size = struct.unpack("<iI", read(f+8, 8))
    assert (f+8+delta, size) == (a, z-a) and a <= pc < z
    return a, z


path = b"/home/ubuntu/hl/code_Mainnet/z_vendor/nybbles/src/nibbles.rs"
assert read(0x439827, 60) == path and read(0x439844, 16) == b"z_vendor/nybbles"
slots = {0x64df828: 0x5baacc0, 0x64df838: 0x5baad10, 0x64df9c0: 0x5baad70}
bindings = {}
locations = {}
rela = elf.get_section_by_name(".rela.dyn")
for offset, info, addend in struct.iter_unpack("<QQq", rela.data()):
    if info == 8 and addend == 0x439827:
        length, line, col = struct.unpack("<QII", read(offset+8, 16))
        assert length == len(path)
        locations[offset] = (line, col)
    if 0x64df000 <= offset < 0x64e0000 or offset in locations:
        if info == 8:
            bindings[offset] = f"RELATIVE addend={addend:#x}"
        elif info & 0xffffffff == 6:
            sym = elf.get_section(rela["sh_link"]).get_symbol(info >> 32)
            bindings[offset] = f"type=6 symbol={sym.name} addend={addend}"
for slot, addr in slots.items():
    assert bindings[slot] == f"RELATIVE addend={addr:#x}"
for va, loc in sorted(locations.items()):
    print("location", hex(va), *loc)
assert len(locations) == 13
refs = {int(r["instruction_va"], 16): r for r in rows(old/"references.tsv")}


def compare(obj):
    matched = set()
    for root, name in zip(rows(old/"roots.tsv"), ("panic_invalid_index", "panic_invalid_slice", "ends_with"), strict=True):
        a, z = frame(int(root["start"], 16))
        assert (a, z) == (int(root["start"], 16), int(root["end"], 16))
        target = bytearray(read(a, z-a))
        assert hashlib.sha256(target).hexdigest() == root["target_sha256"]
        sec, = (s for s in obj.iter_sections() if s.name.startswith(".text.") and name in s.name)
        source = sec.data()
        insns = list(md.disasm(target, a))
        assert sum(i.size for i in insns) == len(source) == z-a
        reloc = obj.get_section_by_name(".rela"+sec.name)
        for r in reloc.iter_relocations():
            j = r["r_offset"]
            i, = (i for i in insns if i.disp_size == 4 and i.address+i.disp_offset == a+j)
            ref = refs[i.address]
            assert r["r_addend"] == -4 and r["r_info_type"] == int(ref["source_relocation_type"])
            dest = a+j+4+struct.unpack_from("<i", target, j)[0]
            assert dest == int(ref["target_va"], 16)
            assert bindings.get(dest, "-") == ref["target_dynamic_relocation"]
            sym = obj.get_section(reloc["sh_link"]).get_symbol(r["r_info_sym"])
            if r["r_info_type"] == 2:
                data = obj.get_section(sym["st_shndx"])
                pos = sym["st_value"]
                size = sym["st_size"] or data.data_size-pos
                blob = data.data()[pos:pos+size]
                if dest in locations:
                    assert len(blob) == 24 and blob[16:] == read(dest+16, 8)
                    pointer, = obj.get_section_by_name(".rela"+data.name).iter_relocations()
                    assert pointer["r_offset"] == pos and pointer["r_info_type"] == 1
                    fn = obj.get_section_by_name(".symtab").get_symbol(pointer["r_info_sym"])
                    start = fn["st_value"] + pointer["r_addend"]
                    n, = struct.unpack_from("<Q", blob, 8)
                    filename = obj.get_section(fn["st_shndx"]).data()[start:start+n]
                    assert filename.endswith(b"nybbles-0.4.8/src/nibbles.rs")
                    label = str(locations[dest])
                else:
                    assert blob and read(dest, size) == blob
                    label = f"literal bytes={size}"
            else:
                assert r["r_info_type"] == 9
                label = sym.name
            print(hex(i.address), hex(dest), label, bindings.get(dest, "-"))
            assert source[j:j+4] == bytes(4)
            target[j:j+4] = bytes(4)
            matched.add(i.address)
        assert target == source
        print(name, len(source), "relocs", reloc.num_relocations(), "normalized", hashlib.sha256(source).hexdigest())
    assert matched == refs.keys()


print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
with tempfile.TemporaryDirectory(dir="work") as tmp:
    subprocess.run(["cargo", "+1.95.0", "rustc", "--manifest-path", packet/"Cargo.toml",
                    "--offline", "--locked", "--release", "-j2", "--target-dir", tmp,
                    "-p", "nybbles", "--", "--emit=obj"], check=True)
    objpath, = Path(tmp).glob("release/deps/nybbles*.o")
    with objpath.open("rb") as stream:
        compare(ELFFile(stream))


def reachable(a, z):
    todo = [a]
    visited = set()
    while todo:
        pc = todo.pop()
        if not a <= pc < z or pc in visited:
            continue
        for i in md.disasm(code[pc-base:z-base], pc):
            if i.address in visited:
                break
            visited.add(i.address)
            if i.group(cs.CS_GRP_JUMP):
                if i.operands[0].type == cs.CS_OP_IMM:
                    todo.append(i.operands[0].imm)
                if i.mnemonic == "jmp":
                    break
            if i.group(cs.CS_GRP_RET) or i.mnemonic in ("ud2", "int3"):
                break
    return visited


def check_call(pc, raw, slot):
    i, = md.disasm(raw, pc)
    op, = i.operands
    assert i.mnemonic == "call" and op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
    if pc+i.size+op.mem.disp != slot:
        raise ValueError("redirected GOT call")


seen = {}
counts = dict.fromkeys(slots, 0)
for hit in re.finditer(b"\xff\x15", code):
    j = hit.start()
    pc = base+j
    slot = pc+6+struct.unpack_from("<i", code, j+2)[0]
    if slot not in slots:
        continue
    a, z = frame(pc)
    if a not in seen:
        seen[a] = reachable(a, z)
    check_call(pc, code[j:j+6], slot)
    ok = pc in seen[a]
    counts[slot] += int(ok)
    print("call", hex(a), hex(z), hex(pc), hex(slot), hex(slots[slot]), "cfg" if ok else "unresolved")
print("reachable", list(counts.values()), "candidate frames", len(seen))
pc = 0x1434a56
assert pc in seen[frame(pc)[0]]
raw = bytearray(read(pc, 6))
check_call(pc, raw, 0x64df9c0)
struct.pack_into("<i", raw, 2, 0x64df838-pc-6)
try:
    check_call(pc, raw, 0x64df9c0)
except ValueError as exc:
    print("control rejected", hex(pc), raw.hex(), exc)
else:
    raise AssertionError("accepted redirected call")

assert list(counts.values()) == [10, 12, 4] and len(seen) == 9
for pc in (0x1434a56, 0x14490e6, 0x4310fa5, 0x5bd6976):
    a, z = frame(pc)
    stack = pc == 0x4310fa5
    start = pc - (16 if stack else 7)
    seq = list(md.disasm(read(start, pc+14-start), start, count=5))
    assert all(i.address in seen[a] for i in seq)
    first, second, call, result, jump = seq
    assert call.address == pc and jump.mnemonic == "jmp"
    assert jump.operands[0].imm in seen[a]
    check_call(pc, call.bytes, 0x64df9c0)
    args = [i.mnemonic+" "+i.op_str for i in (first, second, result)]
    expected = (["mov rdi, qword ptr [rsp + 0x400]", "lea rsi, [rsp + 0x380]", "mov ebp, eax"]
                if stack else ["lea rdi, [rcx + 0x70]", "mov rsi, r12", "mov r12d, eax"])
    assert args == expected
    print("suffix", hex(pc), *args, "join", jump.op_str)

local = Path("src/node115-db/vendor/nybbles-0.4.9/src/nibbles.rs").read_bytes()
assert hashlib.sha256(local).hexdigest() == "bfb7cde2511f5788b1eb1b6e3bd2d809e8353af0de40c9c27f1ef22cafb383e8"
for dest, needle, line in [(0x64bcd68, b'panic!("index out of bounds:', 1275),
                           (0x64bcd80, b'assert!(start <= end, "Cannot slice', 1282),
                           (0x64bcd98, b'assert!(end <= len, "Cannot slice', 1283)]:
    assert needle in local.splitlines()[line-1] and locations[dest][0] != line
    print("0.4.9 location mismatch", hex(dest), locations[dest][0], line)
