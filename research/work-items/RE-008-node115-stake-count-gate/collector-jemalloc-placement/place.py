"""RE-008. Bind the gate's set builder to its adjacent diagnostic pool."""
import hashlib
import subprocess
import sys
from pathlib import Path

import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
print(sys.version, elftools.__version__)
sha = lambda b: hashlib.sha256(b).hexdigest()
binary = Path("artifacts/node/115/hl-node")
digest = sha(binary.read_bytes())
print("RE-008 #115", digest)
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
elf = ELFFile(binary.open("rb"))


def read(va, n):
    off, = elf.address_offsets(va, n)
    elf.stream.seek(off)
    return elf.stream.read(n)


def reference(pc, opcode):
    b = read(pc, len(opcode)+4)
    assert b.startswith(opcode)
    dest = pc+len(b)+int.from_bytes(b[-4:], "little", signed=True)
    print(hex(pc), b.hex(), "->", hex(dest))
    return dest


frames = subprocess.check_output(["readelf", "-wf", binary])
for start, end in [(0x1cdd600, 0x1cddeb5), (0x1cdcdb0, 0x1cdd5f9),
                   (0x4f3cef0, 0x4f3d036), (0x22bdfa0, 0x22be439)]:
    pin = f"pc={start:016x}..{end:016x}".encode()
    assert frames.count(pin) == 1
    print(pin.decode(), sha(read(start, end-start)))
del frames
dyn = {}
for line in subprocess.check_output(["readelf", "-rW", binary]).decode().splitlines():
    parts = line.split()
    if len(parts) >= 4 and parts[2].startswith("R_X86_64_"):
        dyn[int(parts[0], 16)] = parts[2:]


def relative(slot):
    kind, addr = dyn[slot]
    assert kind == "R_X86_64_RELATIVE"
    print(hex(slot), kind, addr)
    return int(addr, 16)


assert reference(0x22be369, b"\xe8") == 0x1cdcdb0
assert relative(reference(0x22be3f5, b"\xff\x15")) == 0x4f3cef0
# Resolve diagnostic objects using only the next, disjoint FDE.
peer = []
for pc in (0x1cdddf3, 0x1cdddfa, 0x1cdde0c, 0x1cdde13,
           0x1cdde37, 0x1cdde3e, 0x1cdde64):
    peer.append(reference(pc, bytes.fromhex("488d15" if pc in
                            (0x1cdddfa, 0x1cdde13, 0x1cdde3e) else "488d3d")))
slots = {}
for name, pc, expected in [
        ("_rjem_malloc", 0x1cdd8c9, 0x6355830),
        ("_rjem_sdallocx", 0x1cdd823, 0x635de30),
        ("handle_alloc_error", 0x1cdddeb, 0x141e251),
        ("panicking5panic", 0x1cdde06, 0x1680e60),
        ("unwrap_failed", 0x1cdde6b, 0x1680c10),
        ("handle_error", 0x22be0ef, 0x141e264)]:
    slots[name] = reference(pc, b"\xff\x15")
    assert relative(slots[name]) == expected
for name in ("memmove", "memcpy", "_Unwind_Resume"):
    kind = "R_X86_64_JUMP_SLOT" if name == "_Unwind_Resume" else "R_X86_64_GLOB_DAT"
    addr, = [k for k, v in dyn.items() if v[0] == kind and v[2].startswith(name+"@")]
    print(hex(addr), dyn[addr])
    if name == "_Unwind_Resume":
        slots[name] = reference(0x1cddeae, b"\xe8")
        assert reference(slots[name], b"\xff\x25") == addr
    else:
        slots[name] = addr
slots["5drift4sort"] = 0x4f67a40  # previously mapped core entry, not a prediction


def diagnostic(obj, sym):
    sec = obj.get_section(sym["st_shndx"])
    data = sec.data()[sym["st_value"]:]
    if sec.name.startswith(".data.rel.ro"):
        rs = obj.get_section_by_name(".rela"+sec.name)
        r, = rs.iter_relocations()
        assert (r["r_info_type"], r["r_offset"], len(data)) == (1, 0, 24)
        file = obj.get_section(rs["sh_link"]).get_symbol(r["r_info_sym"])
        off = file["st_value"] + r["r_addend"]
        n = int.from_bytes(data[8:16], "little")
        path = obj.get_section(file["st_shndx"]).data()[off:off+n]
        assert path.endswith(b"/collections/btree/node.rs")
        dest, = [p for p in peer if read(p, 24) == data and read(relative(p), n) == path]
        print("location", path.decode(), data.hex())
    else:
        assert data.startswith(b"assertion failed")
        dest, = [p for p in peer if read(p, len(data)) == data]
        print("message", data.decode())
    return dest


root = Path("work/ks/deps")
objects = {}
for p in sorted((root/"a").glob("probe.probe.*.rcgu.o")):
    assert p.read_bytes() == (root/"b"/p.name).read_bytes()
    obj = ELFFile(p.open("rb"))
    for s in obj.iter_sections():
        if s.name.startswith(".text.") and obj.get_section_by_name(".rela"+s.name):
            objects[s.name[6:]] = (obj, s)


def symbol(part):
    key, = [k for k in objects if part in k]
    return key


def edges(name):
    obj, sec = objects[name]
    rs = obj.get_section_by_name(".rela"+sec.name)
    for r in rs.iter_relocations():
        yield r, obj.get_section(rs["sh_link"]).get_symbol(r["r_info_sym"])


builder, long = symbol("9bulk_push"), symbol("driftsort_main")
collector, = [k for k in objects if "BTreeSet" in k and "from_iter" in k]
for caller, dest, n in [(symbol("4gate8evaluate"), collector, 2),
                        (collector, builder, 1), (collector, long, 1)]:
    hits = [r["r_offset"] for r, sym in edges(caller) if sym.name == dest
            and r["r_info_type"] == 4 and r["r_addend"] == -4]
    assert len(hits) == n and all(objects[caller][1].data()[i-1] == 232 for i in hits)
    print(caller, hits, dest)

for name, va, length, count in [(builder, 0x1cdcdb0, 2121, 25), (long, 0x4f3cef0, 326, 8)]:
    obj, sec = objects[name]
    raw = sec.data()
    assert len(raw) == length
    placed = bytearray(raw)
    print(name, "raw", sha(raw), raw.hex())
    fields = []
    for r, sym in edges(name):
        i, kind = r["r_offset"], r["r_info_type"]
        assert kind in (2, 4, 9) and r["r_addend"] == -4 and raw[i:i+4] == bytes(4)
        if kind == 2:
            dest = diagnostic(obj, sym)
        else:
            dest, = [v for key, v in slots.items() if key in sym.name]
        print(i, kind, sym.name or obj.get_section(sym["st_shndx"]).name, hex(dest))
        placed[i:i+4] = (dest-4-va-i).to_bytes(4, "little", signed=True)
        fields.append(i)
    assert len(fields) == count
    target = read(va, length)
    print("placed", sha(placed), placed.hex())
    print("raw equal", sum(a == b for a, b in zip(raw, target)), "of", length)
    assert placed == target
    for i in fields + [0]:
        wrong = placed.copy()
        wrong[i] ^= 1
        assert wrong != target
    print("unmasked equal", length, "rejected single-bit mutations", len(fields)+1)
    (root/f"{va:x}.placed").write_bytes(placed)
    if name == builder:
        prior = Path("research/work-items/RE-002-node115-sysroot-peer-relocations/placed.bin")
        before = prior.read_bytes()[43961:43961+length]
        assert sha(before) == "d9304325b98918c54f2827098b39190165b5d5fb3b5995b61998e892307ef04f"
        delta = [i for i in range(length) if before[i] != target[i]]
        print("previous", sha(before), length-len(delta), "differences", delta)
        assert delta == [i+j for i in (1955, 1975, 1982, 2018, 2033, 2040) for j in range(4)]
        # The earlier peer's message is byte-identical but linked elsewhere.
        other = 0x45bfba
        assert read(other, 25) == read(peer[0], 25) == b"assertion failed: len > 0"
        wrong = placed.copy()
        wrong[1975:1979] = (other-4-va-1975).to_bytes(4, "little", signed=True)
        assert wrong != target
        print("alternate len > 0 pool rejected", hex(other), sha(wrong))
