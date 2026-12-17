"""Run from repository root after building the pinned probe. Neither ELF runs."""
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import csv
import sys
import tarfile

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
target = Path("artifacts/node/115/hl-node")
assert sha256(target.read_bytes()).hexdigest() == digest
print("node115", digest)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


class Image:
    def __init__(self, path):
        self.elf = ELFFile(open(path, "rb"))
        assert self.elf["e_machine"] == "EM_X86_64"
        self.load = list(self.elf.iter_segments(type="PT_LOAD"))
        self.rel = {r["r_offset"]: r["r_addend"]
                    for r in self.elf.get_section_by_name(".rela.dyn").iter_relocations()
                    if r["r_info_type"] == 8}

    def read(self, addr, n):
        for seg in self.load:
            off = addr - seg["p_vaddr"]
            if 0 <= off <= seg["p_filesz"] - n:
                self.elf.stream.seek(seg["p_offset"] + off)
                data = self.elf.stream.read(n)
                assert len(data) == n
                return data
        raise ValueError(hex(addr))

    def location(self, addr):
        size, line, col = unpack_from("<QII", self.read(addr+8, 16))
        return self.read(self.rel[addr], size).decode(), line, col

    def table(self, addr):
        assert unpack_from("<QQ", self.read(addr+8, 16)) == (24, 8)
        return [self.rel[addr+i] for i in (0, 24, 32, 40, 48)]


node, build = Image(target), Image(sys.argv[1])
symbols = list(build.elf.get_section_by_name(".symtab").iter_symbols())
probe, = [s for s in symbols if s.name == "probe"]
base = probe["st_value"]
with open("work/index/node-115-fde.tsv") as stream:
    index = {int(r["start_va"], 16): r for r in csv.DictReader(stream, delimiter="\t")}


def fde(start):
    row = index[start]
    address = int(row["fde_va"], 16)
    # #115 .eh_frame pcrel sdata4 initial location and udata4-sized extent.
    distance, length = unpack_from("<iI", node.read(address+8, 8))
    assert address+8+distance == start and start+length == int(row["end_va"], 16)
    assert row["section"] == ".text"
    return node.read(start, length)


def decode(data, addr):
    instructions = {i.address: i for i in md.disasm(data, addr)}
    assert sum(i.size for i in instructions.values()) == len(data)
    return instructions


def rip(i):
    assert i.disp_size == 4 and "rip" in i.op_str
    return i.address+i.size+i.disp


prefix = "/home/ubuntu/hl/code_Mainnet/z_vendor/axum-core/src/"
locations = {a: node.location(a) for a, v in node.rel.items()
             if v in (0x4339cb, 0x432c62)}
assert len(locations) == 6
for a, (path, line, col) in sorted(locations.items()):
    assert path.startswith(prefix)
    print(hex(a), path[len(prefix):], line, col)

for version, checksum, expected in [
    ("0.3.4", "759fa577a247914fd3f7f76d62972792636412fbfd634cd452f6a385a74d2d2c", 6),
    ("0.5.6", "08c78f31d7b1291f7ee735c1c6780ccde7785daae9a9206026862dab7d8792d1", 1),
]:
    archive = Path("work", version+".crate")
    assert sha256(archive.read_bytes()).hexdigest() == checksum
    with tarfile.open(archive) as tar:
        hits = []
        for path, line, col in sorted(locations.values()):
            src = tar.extractfile(f"axum-core-{version}/src/"+path[len(prefix):])
            tail = src.read().splitlines()[line-1][col-1:]
            token = {32: b"unwrap()", 76: b"first.remaining()"}.get(line, b"{")
            hits.append(int(tail.startswith(token)))
        print(version, "coordinate token hits", hits)
        assert sum(hits) == expected

box = 0x2a5ec30
for start, counts in [(box, [0x6430508]), (0x2b77ef0, [0x644aeb8]),
                      (0x2e4cb10, [0x6453460]*4+[0x6453498]*2+[0x6453448]*4),
                      (0x2e4dac0, [0x64534d0]*2)]:
    refs = [(i.address, rip(i)) for i in decode(fde(start), start).values()
            if i.mnemonic == "lea" and "rip" in i.op_str and rip(i) in locations]
    print(hex(start), len(fde(start)), *(f"{x:x}->{y:x}" for x, y in refs))
    assert sorted(y for x, y in refs) == sorted(counts)

caller = decode(fde(0x2e3cb60), 0x2e3cb60)
call = caller[0x2e3dfe7]
assert call.mnemonic == "call" and call.operands[0].imm == box
for addr, op in [(0x2e3dfd7, "rdi, [rsp + 0x540]"), (0x2e3dfdf, "rsi, [rsp + 0x4b8]")]:
    assert caller[addr].mnemonic == "lea" and caller[addr].op_str == op
print("caller 2e3dfe7", call.bytes.hex(), "in rsp+4b8 out rsp+540")

original = fde(box)
compiled = build.read(base, probe["st_size"])
print("FDE vs probe", len(original), len(compiled), sha256(original).hexdigest())
assert (len(original), len(compiled)) == (245, 240)
native = decode(original, box)
local = decode(compiled, base)
for image, code, addr in [(node, native, box), (build, local, base)]:
    for i in code.values():
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].imm in code
            print(f"+{i.address-addr:x} {i.mnemonic} +{i.operands[0].imm-addr:x}")
    for i in code.values():
        if i.mnemonic in ("neg", "movups", "mov") and (i.address-addr < 0x48 or i.address-addr >= 0x85):
            print(f"+{i.address-addr:x} {i.mnemonic} {i.op_str}")
    guard, = [i for i in code.values() if i.mnemonic == "jo"]
    loc = code[guard.operands[0].imm]
    path, line, col = image.location(rip(loc))
    assert path.endswith("axum-core/src/body.rs" if image is node else "axum-core-0.3.4/src/body.rs")
    assert (line, col) == (32, 15)
    assert code[loc.address+loc.size].mnemonic == "call"
    print("guard location", line, col, "call destination",
          hex(image.rel[rip(code[loc.address+loc.size])]))
    for i in code.values():
        if i.mnemonic == "call" and "rip" in i.op_str:
            print(f"call +{i.address-addr:x} slot {rip(i):x} -> {image.rel[rip(i)]:x}")


def check_copy(data):
    # First prefix load through return-value move, exclusive of frame teardown.
    section = data[0x48:0x97]
    other = compiled[0x45:0x94]
    ins = decode(section, box+0x48)
    lea = ins[box+0x89]
    assert lea.mnemonic == "lea" and rip(lea) == 0x6430520
    assert section[:68] == other[:68] and section[72:] == other[72:], "copy mismatch"
    return rip(lea)


table = check_copy(original)
other_table = rip(local[base+0x86])
print("copy raw", sum(x == y for x, y in zip(original[72:151], compiled[69:148])),
      "/79, disp32 at +68", hex(table), hex(other_table))
bad = bytearray(original)
bad[0x88] ^= 1
try:
    check_copy(bad)
except AssertionError as exc:
    assert str(exc) == "copy mismatch"
    print("rejected changed output store")
else:
    raise AssertionError("missed corruption")

for a, b, method in zip(node.table(table), build.table(other_table),
                        ("drop_in_place", "poll_data", "poll_trailers", "is_end_stream", "size_hint")):
    sym, = [s for s in symbols if s["st_value"] == b and method in s.name]
    x, y = fde(a), build.read(b, sym["st_size"])
    print(method, hex(a), len(x), len(y), "raw equal", sum(i == j for i, j in zip(x, y)))
    if method in ("poll_trailers", "is_end_stream", "size_hint"):
        assert x == y
    else:
        if method == "drop_in_place":
            assert "MapErr" in sym.name and "string..String" in sym.name and "axum_core" in sym.name
            print(sym.name)
        assert len(x) == len(y)
        fields = []
        peers = decode(y, b)
        for off, i in ((i.address-a, i) for i in decode(x, a).values()):
            if "rip" in i.op_str and i.disp_size == 4:
                peer = peers[b+off]
                assert "rip" in peer.op_str and peer.disp_offset == i.disp_offset and peer.disp_size == 4
                fields.append(off+i.disp_offset)
            elif i.mnemonic == "call" and i.imm_size == 4:
                peer = peers[b+off]
                assert peer.mnemonic == "call" and peer.imm_offset == i.imm_offset and peer.imm_size == 4
                fields.append(off+i.imm_offset)
        mask = {j for k in fields for j in range(k, k+4)}
        residual = [j for j in range(len(x)) if x[j] != y[j] and j not in mask]
        print("target disp/rel32 offsets", fields, "residual", residual)
        assert not residual
