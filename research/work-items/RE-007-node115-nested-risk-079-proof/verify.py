"""RE-007 #3916. Static cross-object placement, run from checkout root."""
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records, uleb

if not __debug__:
    raise RuntimeError("enable assertions")

def sha(data):
    return hashlib.sha256(data).hexdigest()


node = Path("artifacts/node/115/hl-node")
data = node.read_bytes()
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert sha(data) == digest
elf = ELFFile(node.open("rb"))
assert elf["e_machine"] == "EM_X86_64"
print("node115", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
_, frames = eh_frame_records(data)
fde = {f["start"]: f for f in frames}
relative = {a: v for a, t, v in struct.iter_unpack(
    "<QQq", elf.get_section_by_name(".rela.dyn").data()) if t == 8}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(a, n):
    off = next(elf.address_offsets(a, n))
    return data[off:off+n]


def decode(a, size):
    f = fde[a]
    assert f["end"] == a + size
    raw = read(a, size)
    ins = {i.address: i for i in md.disasm(raw, a)}
    assert sum(i.size for i in ins.values()) == size
    jumps = [i for i in ins.values() if i.group(cs.CS_GRP_JUMP)]
    assert all(i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in ins for i in jumps)
    print(f"FDE {f['fde']:#x} {a:#x}+{size} insns={len(ins)} jumps={len(jumps)} sha256={sha(raw)}")
    return ins


def rip(i):
    mem, = [o.mem for o in i.operands if o.type == cs.CS_OP_MEM]
    assert mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + mem.disp


# Start at the four risk xrefs. Confirm the last writes to both arguments.
caller = decode(0x44831a0, 851)
sites = [0x44833ee, 0x4483433, 0x4483465, 0x44834b4]
for pc in sites:
    i = caller[pc]
    assert i.mnemonic == "call"
    slot = rip(i)
    if pc == sites[0]:
        entry = relative[slot]
    assert relative[slot] == entry
    args = {}
    for j in reversed([j for j in caller.values() if j.address < pc]):
        assert not j.group(cs.CS_GRP_JUMP) and j.mnemonic != "call"
        for reg in j.regs_access()[1]:
            name = j.reg_name(reg)
            if name in ("edi", "rdi", "esi", "rsi"):
                args.setdefault(name[-2:], j)
        if len(args) == 2:
            break
    assert args["di"].mnemonic == "xor" and args["di"].op_str == "edi, edi"
    assert args["si"].mnemonic == "lea" and args["si"].op_str.startswith("rsi,")
    loc = rip(args["si"])
    length, line, col = struct.unpack("<QII", read(loc+8, 16))
    print(f"risk {pc:#x} slot={slot:#x} entry={entry:#x} kind=0 {read(relative[loc], length).decode()}:{line}:{col}")

packet = Path(__file__).resolve().parent.parent / "RE-001-node115-overflow-event-identity"
log = (packet / "offline.log").read_bytes()
records = (packet / "windows.json").read_bytes()
bodies = (packet / "bodies.bin").read_bytes()
assert sha(log) == "ba4442fb99b1d692e01e83a1d89fdc26d9b6c759dd0aee55383c06395c8386b7"
assert sha(records) == "57c61ab570d48408ee1e84b90519c63d6099cd42b8e23089748c4ec780dcd2da"
assert sha(bodies) == "86a04ab4b669dad0496eb263dd8592728f78a45e1c0e73d7c0ec0871f51d11ad"
sink, reset, vec, tree = json.loads(records)["records"]
assert entry == sink["start"]
kinds = {2: "PC32", 4: "PLT32", 9: "GOTPCREL"}


def object_fields(record):
    # The published listing truncates names. Use only the prefix before
    # the arrow, never its destination column or JSON target_destinations.
    listing = log.decode().split("== " + record["label"] + " ", 1)[1].split("== ", 1)[0]
    symbols = {int(o, 16): (k, s) for o, k, s in re.findall(
        r"(?m)^ +\+0x(\w+) R_X86_64_(\w+) +(\S+)", listing)}
    assert len(symbols) == len(record["relocations"])
    for r in record["relocations"]:
        off = r["offset"]
        kind, name = symbols[off]
        assert kind == kinds[r["kind"]] and r["width"] == 4
        yield off, kind, name, r["addend"]


peer = reset["start"]
decode(peer, 531)
bindings = {}
peer_fixed = set(range(531))
for off, kind, name, addend in object_fields(reset):
    p = peer + off
    for n in range(off, off+4):
        peer_fixed.remove(n)
    value = p + struct.unpack("<i", read(p, 4))[0] - addend
    assert bindings.setdefault((kind, name), value) == value
    if kind == "GOTPCREL":
        assert value in relative

assert len(peer_fixed) == 383
assert all(read(peer, 531)[n] == bodies[reset["source_offset"] + n] for n in peer_fixed)

# Independently identify the insert specialization by both conversion calls.
insert = 0x3cded00
calls = decode(insert, 1177)
for conversion in (vec, tree):
    dest = conversion["start"]
    assert sha(read(dest, fde[dest]["end"] - dest)) == conversion["target_body_sha256"]
    xref, = [i.address for i in calls.values() if i.mnemonic == "call"
             and i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm == dest]
    print(f"insert conversion {xref:#x}->{dest:#x}")

source = bodies[:369]
assert sha(source) == sink["source_body_sha256"]
print("registered ThinLTO object", source.hex())
fields = {}
fixed = set(range(len(source)))
for off, kind, name, addend in object_fields(sink):
    if "adaptive_map" in name:
        assert kind == "PLT32"
        s = insert
    else:
        s = bindings[kind, name]
    value = struct.pack("<i", s + addend - (entry + off))
    fields[off] = value
    for pos in range(off, off+4):
        fixed.remove(pos)
    helper = f" -> {relative[s]:#x}" if kind == "GOTPCREL" else ""
    print(f"+{off:03x} {kind} {name} S={s:#x}{helper} A={addend} predicted={value.hex()}")


def matches(raw):
    return (len(raw) == len(source) and all(raw[i] == source[i] for i in fixed)
            and all(raw[o:o+4] == v for o, v in fields.items()))


raw = read(entry, len(source))
diff = [i for i, (x, y) in enumerate(zip(raw, source)) if x != y]
assert len(fields) == 26 and len(fixed) == 265 and len(diff) == 104 and matches(raw)
print("raw unequal", len(diff), "fixed", len(fixed), "predicted", 4*len(fields), "matched", len(raw))
ins = decode(entry, len(source))

# The first row protects the insert. The last protects the slow unlock
# while unwinding. Offsets are relative to the recorder's function start.
def table(blob):
    assert blob[:2] == b"\xff\x9b"
    assert blob[3] == 1
    end = 5 + blob[4]
    pos = 5
    rows = []
    while pos < end:
        row = []
        for _ in range(4):
            v, pos = uleb(blob, pos, end)
            row.append(v)
        rows.append(tuple(row))
    return rows


lsda = fde[entry]["lsda"]
blob = read(lsda, 21)
rows = table(blob)
assert rows == [(0x4d, 0x1a, 0x13d, 0), (0x67, 0xf3, 0, 0), (0x15a, 15, 0x16b, 1)]
print(f"LSDA {lsda:#x} header+sites={blob.hex()}")
for start, length, pad, action in rows:
    covered = [hex(i.address) for i in ins.values() if i.mnemonic == "call"
               and start <= i.address-entry < start+length]
    assert not pad or entry+pad in ins
    print(f"+{start:#x} len={length} pad=+{pad:#x} action={action} calls={covered}")


def trace(offsets):
    for off in offsets:
        i = ins[entry+off]
        print(f"{i.address:#x} {i.mnemonic} {i.op_str}")


trace([0x3e, 0x41, 0x44, 0x49, 0x4d, 0x51, 0x58, 0x5d, 0x62])
trace([0x13d, 0x140, 0x142, 0x147, 0x150, 0x152, 0x155, 0x15a, 0x161, 0x163, 0x169, 0x16b])
assert ins[entry+0x62].operands[0].imm == insert
assert rip(ins[entry+0x51]) == rip(ins[entry+0x147]) + 8
assert rip(ins[entry+0x147]) == rip(ins[entry+0x6e])
assert ins[entry+0x150].operands[0].imm == entry + rows[2][0]
assert rip(ins[entry+0x163]) == rip(ins[entry+0x12f])
assert ins[entry+0x169].operands[0].imm == entry + 0x152


def flip(buf, index):
    bad = bytearray(buf)
    bad[index] ^= 1
    return bad


assert all(not matches(flip(raw, n)) for n in range(len(raw)))
# Perturb the first landing in the real call-site table. A one-bit flip
# lands on a valid ret, so checking instruction alignment alone is unsafe.
def valid_landing(candidate):
    pad = entry + table(candidate)[0][2]
    return (pad in ins and ins[pad].mnemonic == "mov"
            and ins[pad].op_str == "rbx, rax" and pad + ins[pad].size == entry + 0x140)


assert valid_landing(blob)
bad = flip(blob, 7)
wrong = entry + table(bad)[0][2]
assert ins[wrong].mnemonic == "ret" and not valid_landing(bad)
print(f"rejected 369/369 text flips and LSDA landing {wrong:#x} (aligned ret)")
