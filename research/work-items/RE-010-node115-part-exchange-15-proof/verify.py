"""Offline placement proof for #115. Run from repository root, Python without -O."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import iter_unpack, pack, unpack_from
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-008-node115-staking-identity-batch-8"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ENTRY = 0x2c77640
FLAGS = ("--edition=2024 --crate-type=cdylib --crate-name=p -Copt-level=3 "
         "-Coverflow-checks=yes -Ccodegen-units=16 -Clto=thin -Csave-temps "
         "-Clink-arg=-Wl,--unresolved-symbols=ignore-all").split()


def rebuild():
    source = (BASE / "probe.rs").read_bytes()
    print("probe.rs sha256", sha256(source).hexdigest())
    with tempfile.TemporaryDirectory(dir="work") as folder:
        path = Path(folder)
        (path / "probe.rs").write_bytes(source)
        cmd = ["rustc", "+1.95.0", *FLAGS, "probe.rs", "-o", "lib.so"]
        print(" ".join(cmd))
        subprocess.run(cmd, cwd=folder, check=True)
        hits = []
        for file in path.glob("lib.p.*rcgu.o"):
            if "no-opt" in file.name:
                continue
            elf = ELFFile(BytesIO(file.read_bytes()))
            if elf.get_section_by_name(".text.validator_action"):
                hits.append(elf)
        obj, = hits
        return obj


def relocs(obj, name):
    section = obj.get_section_by_name(".rela" + name)
    symbols = obj.get_section(section["sh_link"])
    for r in section.iter_relocations():
        sym = symbols.get_symbol(r["r_info_sym"])
        label = sym.name or obj.get_section(sym["st_shndx"]).name
        assert sym["st_value"] == 0
        yield r["r_offset"], r["r_info_type"], label, r["r_addend"]


def differences(left, right):
    assert len(left) == len(right)
    return [i for i, (a, b) in enumerate(zip(left, right)) if a != b]


def matches(raw, observed, fields):
    # Compare separately. Never write a relocated body.
    covered = set()
    for off, value in fields.items():
        if observed[off:off+4] != value:
            return False
        covered.update(range(off, off+4))
    return not set(differences(raw, observed)) - covered


def flip(data, offset):
    return data[:offset] + bytes([data[offset] ^ 1]) + data[offset+1:]


print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
      "capstone", cs.__version__, "pyelftools", elftools.__version__)
image = Path("artifacts/node/115/hl-node").read_bytes()
assert sha256(image).hexdigest() == DIGEST
print("node115", DIGEST)
node = ELFFile(BytesIO(image))
loads = [s for s in node.iter_segments() if s["p_type"] == "PT_LOAD"]


def read(va, size):
    seg, = [s for s in loads if s["p_vaddr"] <= va and
            va + size <= s["p_vaddr"] + s["p_filesz"]]
    pos = va - seg["p_vaddr"] + seg["p_offset"]
    return image[pos:pos+size]


# Independently decode the search table, then check the actual FDE start/range.
header = node.get_section_by_name(".eh_frame_hdr")
h = header["sh_addr"]
data = header.data()
assert data[:4] == bytes.fromhex("011b033b")
index = {h+a: h+b for a, b in iter_unpack("<ii", data[12:])}
assert len(index) == unpack_from("<I", data, 8)[0]


def extent(start):
    addr = index[start]
    rel, size = unpack_from("<iI", read(addr+8, 8))
    assert addr+8+rel == start
    return size


md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def body(start):
    size = extent(start)
    ins = list(md.disasm(read(start, size), start))
    assert sum(i.size for i in ins) == size
    return ins


def edge(i):
    op = i.operands[-1]
    if op.type == cs.CS_OP_IMM:
        return op.imm
    if op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP:
        return i.address + i.size + op.mem.disp


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


# Derive placements from outside validator_action before reading its text.
for caller in (0x2bdbaa0, 0x2c0f350):
    call, = [i for i in body(caller) if i.mnemonic == "call" and edge(i) == ENTRY]
    show(call)
peer = body(0x2bf00f0)
places = {}
for role, size in [("drop_error", 842), ("clone", 671)]:
    call, = [i for i in peer if i.mnemonic == "call" and
             i.operands[0].type == cs.CS_OP_IMM and edge(i) in index and extent(edge(i)) == size]
    show(call)
    places[role] = edge(call)

rela = node.get_section_by_name(".rela.dyn")
dyn = node.get_section(rela["sh_link"])
relative = {}
imports = {}
for addr, info, addend in iter_unpack("<QQq", rela.data()):
    if info == 8:
        relative[addr] = addend
    elif info & 0xffffffff == 6:
        imports[addr] = dyn.get_symbol(info >> 32).name
places["memcmp"], = [a for a, name in imports.items() if name == "memcmp"]
helpers = {"current_signer": 0x3c3f5a0, "permits_signer_change": 0x3c377b0,
           "undelegated_balance": 0x3c3b8e0, "apply_action": 0x3c3d480}
for role, dest in helpers.items():
    places[role], = [a for a, ptr in relative.items() if ptr == dest]
    print(f"{role} RELATIVE {places[role]:x} -> {dest:x} FDE {extent(dest)}")

# Search actual 285-byte FDEs for the combination of two outgoing edges.
candidates = []
for start, rec in index.items():
    if read(rec+12, 4) != pack("<I", 285):
        continue
    calls = [i for i in body(start) if i.mnemonic == "call"]
    if len(calls) == 2 and edge(calls[0]) == places["drop_error"] and relative.get(edge(calls[1])) == 0x3c34fd0:
        candidates.append((start, calls))
(places["delegate"], calls), = candidates
print(f"unique delegate {places['delegate']:x} second callee 3c34fd0 FDE {extent(0x3c34fd0)}")
for i in calls:
    show(i)

layout = node.get_section_by_name(".data.rel.ro")
lo = layout["sh_addr"]
locations = [a for a, ptr in relative.items()
             if lo <= a <= lo + layout["sh_size"] - 24 and read(a+8, 16) == pack("<QII", 28, 195, 40)
             and read(ptr, 28) == b"l1/src/exchange/impl_user.rs"]
assert len(locations) == 2
twin, = [i for i in body(0x560fa10) if i.mnemonic == "lea" and edge(i) in locations]
show(twin)
places[".data.rel.ro"], = set(locations) - {edge(twin)}
print("impl_user.rs:195:40 candidates", *map(hex, sorted(locations)))

obj = rebuild()
name = ".text.validator_action"
raw = obj.get_section_by_name(name).data()
assert raw == (BASE / "bodies.bin").read_bytes()
print("object text", raw.hex())
fields = {}
for off, kind, symbol, add in relocs(obj, name):
    if symbol in places:
        role = symbol
    else:
        role, = [key for key in ("drop_error", "clone", "delegate", ".data.rel.ro") if key in symbol]
    assert kind == (2 if role == ".data.rel.ro" else 9 if role in helpers or role == "memcmp" else 4)
    if role == ".data.rel.ro":
        record_data = obj.get_section_by_name(symbol).data()
        pointer, = relocs(obj, symbol)
        print("object Location", record_data.hex(), "relocation", pointer)
        print("target Location", read(places[role], 24).hex(), "RELATIVE",
              hex(relative[places[role]]))
        assert record_data[8:] != read(places[role]+8, 16)
    assert add == -4 and raw[off:off+4] == bytes(4)
    fields[off] = pack("<i", places[role] + add - (ENTRY + off))
    print(f"+{off:x} type={kind} {symbol} {add} -> {places[role]:x} expected={fields[off].hex()}")
assert len(fields) == 10

actual = read(ENTRY, extent(ENTRY))
ins = body(ENTRY)
starts = {i.address for i in ins}
branches = [i for i in ins if i.group(cs.CS_GRP_JUMP)]
assert all(edge(i) in starts for i in branches)
print("instructions", len(ins), "internal branches", len(branches))
for off in fields:
    i, = [i for i in ins if i.address + i.size == ENTRY + off + 4]
    show(i)
print("raw text differing offsets", differences(raw, actual))
assert matches(raw, actual, fields)
print("placement comparison", len(actual), "bytes agree")

# Place the object FDE via its section relocation and .eh_frame_hdr.
frames = obj.get_section_by_name(".eh_frame").data()
(loc, kind, symbol, add), = [r for r in relocs(obj, ".eh_frame") if r[2] == name]
assert (kind, add) == (2, 0)
print(f".eh_frame+{loc:x} type={kind} {symbol} {add}")
start = loc - 8
length, back = unpack_from("<II", frames, start)
fde = frames[start:start+4+length]
cie_pos = start+4-back
cie = frames[cie_pos:cie_pos+4+unpack_from("<I", frames, cie_pos)[0]]
assert len(cie) == 24 and len(fde) == 76
# First CIE in the table, also shared by the preceding FDE.
cie_va = h+4+unpack_from("<i", data, 4)[0]
prev = index[max(a for a in index if a < ENTRY)]
assert prev+4-unpack_from("<I", read(prev+4, 4))[0] == cie_va
assert read(cie_va, len(cie)) == cie
record = index[ENTRY]
unwind = {4: pack("<I", record+4-cie_va), 8: pack("<i", ENTRY+add-(record+8))}
target_fde = read(record, len(fde))
print(f"object CIE {cie.hex()} target={cie_va:x}")
print(f"object FDE {fde.hex()}")
print(f"target FDE {record:x} {target_fde.hex()}")
print("raw FDE differing offsets", differences(fde, target_fde))
assert matches(fde, target_fde, unwind)
print("unwind placement comparison 76 FDE + 24 shared CIE bytes agree")

for label, original, candidate, prediction in [
        ("text", raw, actual, fields), ("FDE", fde, target_fde, unwind)]:
    for offset in range(len(candidate)):
        assert not matches(original, flip(candidate, offset), prediction), (label, offset)
    print(label, "single-byte bit-0 mutations rejected", len(candidate))
wrong = dict(fields)
wrong[0x147] = pack("<i", edge(twin) - (ENTRY+0x147+4))
assert not matches(raw, actual, wrong)
print("rejected alternate placement using twin Location", hex(edge(twin)))
