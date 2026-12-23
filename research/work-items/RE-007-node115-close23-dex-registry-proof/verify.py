"""RE-007 #3920. Static ELF placement of the six push_book references."""
import csv
import hashlib
import json
import struct
import subprocess
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
packet = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
sha = lambda b: hashlib.sha256(b).hexdigest()
digest = sha(target.read_bytes())
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-007 #3920 node #115", digest)
elf = ELFFile(target.open("rb"))
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
with open("work/index/node-115-fde.tsv") as f:
    index = {int(r["start_va"], 16): r for r in csv.DictReader(f, delimiter="\t")}


def read(va, n):
    elf.stream.seek(next(elf.address_offsets(va, n)))
    data = elf.stream.read(n)
    assert len(data) == n
    return data


def body(va):
    # Validate the pcrel sdata4 start and range in the actual .eh_frame.
    row = index[va]
    p = int(row["fde_va"], 16)
    size, back, delta, length = struct.unpack("<IIiI", read(p, 16))
    assert size >= 12 and p + 4 - back == int(row["cie_va"], 16)
    assert p + 8 + delta == va and va + length == int(row["end_va"], 16)
    assert row["section"] == ".text" and length == int(row["size"])
    return read(va, length)


def lsda(va):
    p = int(index[va]["fde_va"], 16) + 16
    width, delta = struct.unpack("<Bi", read(p, 5))
    assert width == 4 and p + 1 + delta == int(index[va]["lsda_va"], 16)
    return p + 1 + delta


def code(va):
    data = body(va)
    ins = {i.address: i for i in md.disasm(data, va)}
    assert sum(i.size for i in ins.values()) == len(data)
    return ins


def edge(ins, mnemonic="call"):
    assert ins.mnemonic == mnemonic
    op = ins.operands[-1]
    if op.type == X86_OP_IMM:
        return op.imm
    assert op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP
    return ins.address + ins.size + op.mem.disp


# Select addresses before reading any operands of push.
caller = code(0x38B3F90)
base = edge(caller[0x38B4230])
assert caller[0x38B422D].op_str == "rdi, r13"
peer = code(0x389B9F0)
assert peer[0x389BA64].op_str == "edx, 0x120" and peer[0x389BA6C].op_str == "r15"
assert edge(peer[0x389BB17], "jmp") == 0x389BA50
grow = edge(peer[0x389BB11])
copy = edge(peer[0x389BA34], "mov")
resume = edge(peer[0x389BC1B])
panic = edge(peer[0x389BC20])
drop = edge(code(0x41177D0)[0x4119481])
jump = next(md.disasm(read(resume, 6), resume))
jump_slot = edge(jump, "jmp")
dynsym = elf.get_section_by_name(".dynsym")
rel = {}
for name in [".rela.dyn", ".rela.plt"]:
    for slot, info, add in struct.iter_unpack("<QQq", elf.get_section_by_name(name).data()):
        if slot in (copy, grow, panic, jump_slot) or (info == 8 and add == 0x43BCE50):
            rel[slot] = (info & 0xffffffff, dynsym.get_symbol(info >> 32).name, add)
assert rel[copy] == (6, "memcpy", 0) and rel[jump_slot] == (7, "_Unwind_Resume", 0)
assert rel[grow] == (8, "", 0x43BCE50) and rel[panic] == (8, "", 0x1680CAB)
growth = code(rel[grow][2])
assert growth[0x43BCE76].op_str == "r8d, 8" and growth[0x43BCE7C].op_str == "r9d, 0x120"
print("register_asset ->", hex(base), "drop peer ->", hex(drop), "PLT ->", hex(jump_slot))
for addr in sorted(rel):
    kind, sym, add = rel[addr]
    print("dynamic", hex(addr), kind, sym or hex(add))

# Distinguish the two book copies using the independently compared cleanup pair.
helpers = {0x3F11000: "get_or_init_slow", 0x38EEA60: "IndexMap", 0x38ED080: "Half",
           drop: "Book", rel[grow][2]: "grow_one", rel[panic][2]: "panic_in_cleanup"}
windows = json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())["windows"]
for addr, token in helpers.items():
    row, = [r for r in windows if r["start"] == addr and token in r["label"]]
    assert sha(body(addr)) == row["target_body_sha256"]
    print("helper", hex(addr), token, row["target_body_sha256"])
candidates = [a for a, r in index.items() if r["section"] == ".text" and r["size"] == "477"]
matches = []
for a in candidates:
    data = body(a)
    seq = list(md.disasm(data, a))
    calls = [i for i in seq if i.mnemonic == "call"]
    if len(calls) != 5 or not all(i.operands[0].type == X86_OP_IMM for i in calls[:4]):
        continue
    if [edge(i) for i in calls[:4]] == [0x3F11000, 0x38EEA60, 0x38ED080, resume]:
        assert edge(calls[4]) == panic
        matches.append(a)
ctor, = matches
book = code(ctor)
assert edge(book[ctor + 0x85], "je") == ctor + 0x1a2
assert edge(book[ctor + 0x1b5], "jmp") == ctor + 0x8b
assert book[ctor + 0x181].op_str == "qword ptr [rbx + 0x108], r14"
assert book[ctor + 0x15d].op_str == "qword ptr [rbx + 0x110], r15"
print("477-byte FDEs", len(candidates), "unique helper sequence", hex(ctor))

out = Path("work/close23-append.o")
cmd = ["rustc", "+1.95.0", "--edition=2024", "-O", "--crate-type=lib",
       "--target=x86_64-unknown-linux-gnu", "--emit=obj", str(packet / "append.rs"), "-o", str(out)]
subprocess.run(cmd, check=True)
obj = ELFFile(out.open("rb"))
symbols = obj.get_section_by_name(".symtab")


def extract(fragment):
    sym, = [s for s in symbols.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"
            and fragment in s.name]
    section = obj.get_section(sym["st_shndx"])
    assert not sym["st_value"] and sym["st_size"] == section.data_size
    print("object", sym.name, section.data_size, section.data().hex())
    relocations = []
    table = obj.get_section_by_name(".rela" + section.name)
    assert table["sh_info"] == sym["st_shndx"]
    for r in table.iter_relocations():
        ref = symbols.get_symbol(r["r_info_sym"])
        label = ref.name or obj.get_section(ref["st_shndx"]).name
        item = (r["r_offset"], r["r_info_type"], r["r_addend"], label)
        print("RELA", *item)
        relocations.append(item)
    return section.data(), relocations


source, refs = extract("push")
projection, _ = extract("4book17")
print("constructor extent remains open", len(projection), len(body(ctor)))
raw = body(base)
assert len(raw) == len(source) == 114
assert sha(source) == "15f8d5237257c837646b24a0a3a73d9c7a0f2d78ea9ebe6c3f6798fb1e43bb92"
print("target push", raw.hex())
cfg = code(base)
assert edge(cfg[base + 30], "jne") == base + 41
assert cfg[base + 86].mnemonic == "ret"
assert cfg[base + 58].op_str == "edx, 0x120"
fields = [(4, "4book17", ctor), (9, "grow_one", grow), (9, "memcpy", copy),
          (4, "drop_in_place$LT$append..Book", drop), (4, "_Unwind_Resume", resume),
          (9, "panic_in_cleanup", panic)]
def check_field(off, add, placement):
    predicted = struct.pack("<i", placement + add - (base + off))
    observed = raw[off:off+4]
    if predicted != observed:
        raise ValueError("wrong linked displacement")
    return predicted.hex(), observed.hex()


coverage = set()
for (off, typ, add, name), (kind, token, placement) in zip(refs, fields, strict=True):
    assert kind == typ and token in name and add == -4
    ins = cfg[base + off - (1 if typ == 4 else 2)]
    assert ins.mnemonic == "call" and ins.address + ins.size == base + off + 4
    assert ins.operands[0].type == (X86_OP_IMM if typ == 4 else X86_OP_MEM)
    predicted, observed = check_field(off, add, placement)
    print("field", off, hex(placement), "predict", predicted, "actual", observed)
    assert edge(ins) == placement
    coverage.update(range(off, off + 4))
diff = [i for i, (x, y) in enumerate(zip(raw, source)) if x != y]
assert len(coverage) == 24 and set(diff) <= coverage and len(diff) == 22
print("push raw 92/114 differences", *diff)
print("90/90 outside RELA, 24/24 predicted from placements; no text edits")

# The call-site entries here have single-byte ULEBs. Reject any other encoding.
table = obj.get_section_by_name(".gcc_except_table.push")
assert obj.get_section_by_name(".rela.gcc_except_table.push") is None
exception = read(lsda(base), table.data_size)
assert exception == table.data() and len(exception) == 32


def landings(data):
    assert data[:5] == bytes.fromhex("ff9b190114") and max(data[5:25]) < 128
    sites = list(struct.iter_unpack("BBBB", data[5:25]))
    assert all(a + n == b for (a, n, _, _), (b, *_) in zip(sites, sites[1:]))
    assert sites[0][0] == 0 and sum(s[1] for s in sites) == len(raw)
    return [(pad, action) for i in cfg.values() if i.mnemonic == "call"
            for start, size, pad, action in sites if start <= i.address-base < start+size]


expected = [(0, 0), (87, 0), (0, 0), (108, 1), (0, 0), (0, 0)]
def check_sites(data):
    if landings(data) != expected:
        raise ValueError("wrong call-site routing")


check_sites(exception)
print("LSDA", hex(lsda(base)), exception.hex(), "call pads/actions", expected)
bad = bytearray(exception)
bad[11] ^= 1
try:
    check_sites(bad)
except ValueError:
    assert landings(bad)[1] == (86, 0)
else:
    raise AssertionError("bad landing pad accepted")
print("control rejected corrupt growth landing pad +86 (ret)")
alias, = [a for a in rel if a != grow and rel[a] == rel[grow]]
off, _, add, _ = refs[1]
try:
    check_field(off, add, alias)
except ValueError:
    pass
else:
    raise AssertionError("alias accepted")
print("control rejected alternate grow slot", hex(alias), "same helper", hex(rel[alias][2]))


def tail_stores(ins):
    # Both constructors preserve the two incoming words in callee-saved registers.
    origins = {}
    stores = {}
    for i in ins:
        if i.mnemonic == "ret":
            break
        if i.mnemonic == "mov":
            dst, src = i.op_str.split(", ")
            if dst in ("r14", "r15", "rbx"):
                assert dst not in origins
                origins[dst] = src
            for disp in (264, 272, 280):
                if dst == f"qword ptr [rbx + {disp:#x}]":
                    assert origins["rbx"] == "rdi" and disp not in stores
                    stores[disp] = origins.get(src, src)
    return stores


tail = tail_stores(book.values())
assert tail == tail_stores(md.disasm(projection, 0)) == {264: "rdx", 272: "rsi", 280: "0"}
print("constructor tail stores (normal path)", tail)
