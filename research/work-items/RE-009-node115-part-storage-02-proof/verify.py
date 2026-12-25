"""Run from repository root. Only the new Rust probe is executed."""
import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
SRC = Path("src/node115-db-hub-byte-key")
TARGET = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = 0x100000
if not __debug__:
    raise SystemExit("run without -O")
with TARGET.open("rb") as f:
    digest = hashlib.file_digest(f, "sha256").hexdigest()
    assert digest == SHA
    print("node115", digest, "capstone", cs.__version__)
    elf = ELFFile(f)
    text = elf.get_section_by_name(".text")
    frames = elf.get_section_by_name(".eh_frame")

    def read(section, va, size):
        offset = va - section["sh_addr"]
        assert 0 <= offset <= section["sh_size"] - size
        f.seek(section["sh_offset"] + offset)
        return f.read(size)

    def body(fde, start, end):
        size, back, delta, length = struct.unpack("<IIiI", read(frames, fde, 16))
        cie = fde + 4 - back
        assert cie == 0x103d604 and size >= 12
        # zPLR, personality, LSDA and PC-relative signed four-byte FDE pointer
        assert read(frames, cie + 4, 21).hex() == "00000000017a504c5200017810079b11244b051b1b"
        assert fde + 8 + delta == start and start + length == end
        data = read(text, start, length)
        print(f"FDE {fde:#x} [{start:#x},{end:#x})", hashlib.sha256(data).hexdigest())
        return data

    owner = body(0x10699b4, 0x1692ca0, 0x1692fe9)
    body(0x106a190, 0x1698c00, 0x1698d08)

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(data):
    ins = {i.address: i for i in md.disasm(data, 0x1692ca0)}
    assert sum(i.size for i in ins.values()) == len(data)
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in ins
    for pc, target in [(0xd16, 0xf6c), (0xd48, 0xd80), (0xd65, 0xd40),
                       (0xd6d, 0xd94), (0xd6f, 0xd83), (0xd87, 0xf6c),
                       (0xd92, 0xd24), (0xe02, 0x8c00)]:
        dst = (0x1690000 if target == 0x8c00 else 0x1692000) + target
        assert ins[0x1692000 + pc].operands[0].imm == dst
    return ins


def expected(ins, hub, nodes):
    def load(buf, pc, origin=0, index=0):
        op = ins[0x1692000 + pc].operands[1]
        off = origin + op.mem.disp + index * op.mem.scale
        assert 0 <= off <= len(buf) - op.size
        return int.from_bytes(buf[off:off + op.size], "little")

    for key in range(256):
        addr = load(hub, 0xd0f)
        height = load(hub, 0xd1c)
        while addr:
            start = addr - BASE
            count = load(nodes, 0xd24, start)
            index = 0
            while index < count:
                candidate = load(nodes, 0xd4a, start, index - 1)
                if key <= candidate:
                    break
                index += 1
            if index < count and key == candidate:
                yield load(nodes, 0xd97, start, index) + ins[0x1692d9c].operands[1].imm
                break
            if height == 0:
                yield 0
                break
            height -= 1
            addr = load(nodes, 0xd8d, start, index)
        else:
            yield 0


ins = decode(owner)
for pc, i in ins.items():
    if 0x1692d0f <= pc < 0x1692da0 or pc in (0x1692cae, 0x1692dfc, 0x1692e02):
        print(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
bad = bytearray(owner)
pos = 0x1692d97 - 0x1692ca0 + ins[0x1692d97].disp_offset
assert bad[pos] == 8
bad[pos] = 0
mutant = decode(bad)

nodes = bytearray(13 * 256)
roots = list(range(20, 221, 20))
for n, keys in enumerate([roots] + [[a, b] for a, b in
                                    zip([0] + [x+1 for x in roots],
                                        [x-1 for x in roots] + [255])]):
    start = n * 256
    struct.pack_into("<H", nodes, start + 98, len(keys))
    nodes[start + 100:start + 100 + len(keys)] = bytes(keys)
    for j, key in enumerate(keys):
        struct.pack_into("<Q", nodes, start + 8 + j*8, 0x200000 + key*64)
    if n:
        struct.pack_into("<Q", nodes, 112 + (n-1)*8, BASE + start)

run = subprocess.check_output
print(run(["rustc", "+1.95.0", "-V"], text=True).strip())
with tempfile.TemporaryDirectory(dir="work") as tmp:
    run(["cargo", "+1.95.0", "build", "-j2", "--offline", "--locked", "--release",
         "--manifest-path", SRC / "Cargo.toml", "--target-dir", tmp])
    probe = Path(tmp) / "probe"
    lib = Path(tmp) / "release/libnode115_db_hub_byte_key.rlib"
    run(["rustc", "+1.95.0", "--edition=2024", "-O", PACKET / "probe.rs",
         "--extern", f"node115_db_hub_byte_key={lib}", "-o", probe])
    for root, height in [(0, 1), (BASE, 0), (BASE, 1)]:
        hub = struct.pack("<24xQQ", root, height)
        got = list(map(int, run([probe], input=hub + nodes).split()))
        assert got == list(expected(ins, hub, nodes))
        errors = sum(a != b for a, b in zip(got, expected(mutant, hub, nodes), strict=True))
        assert errors == sum(bool(x) for x in got)
        print(f"root={root:#x} height={height} equal={len(got)} hits={errors} "
              f"mutated +8 to +0 mismatches={errors}")
    assert errors == 35
