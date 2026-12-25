"""Offline RE-002 #3929. Run from repository root, Python 3.9+."""
import json
import re
import struct
from hashlib import sha256
from io import BytesIO
from pathlib import Path

from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("Assertions required")


def digest(data):
    return sha256(data).hexdigest()


node = Path("artifacts/node/115/hl-node").read_bytes()
assert digest(node) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest(node))
elf = ELFFile(BytesIO(node))
assert elf["e_machine"] == "EM_X86_64" and elf.little_endian


def read(va, size, section=".text"):
    s = elf.get_section_by_name(section)
    delta = va - s["sh_addr"]
    assert 0 <= delta <= s["sh_size"] - size
    pos = s["sh_offset"] + delta
    return node[pos:pos + size]


def source(path, *needles):
    data = (Path("src/node115-db/vendor") / path).read_bytes()
    print(path, digest(data))
    text = data.decode()
    assert all(n in text for n in needles)
    return text


source("crc-catalog-2.5.0/Cargo.toml", 'version = "2.5.0"')
source("crc-3.4.0/Cargo.lock", 'name = "crc-catalog"\nversion = "2.4.0"')
source("alloy-eip2124-0.2.0/src/forkid.rs", "Crc::<u32>::new(&CRC_32_ISO_HDLC)",
       "CRC_32_IEEE.checksum(&genesis[..]).to_be_bytes()")
source("crc-3.4.0/src/lib.rs", "type DefaultImpl = Table<1>", "type Data<W> = [[W; 256]; L]")
source("crc-3.4.0/src/table.rs", "table[0][i] = crc32(poly, reflect, i as u32)")
catalog = source("crc-catalog-2.5.0/src/algorithm.rs")
mask = 0xffffffff


def reverse(x):
    return int(f"{x:032b}"[::-1], 2)


def lane(poly, reflected):
    # Work most-significant bit first, reversing endpoints for reflected input.
    for i in range(256):
        x = reverse(i) if reflected else i << 24
        for _ in range(8):
            x = ((x << 1) & mask) ^ (poly if x >> 31 else 0)
        yield reverse(x) if reflected else x


groups = {}
for name, body in re.findall(r"pub const (CRC_32_\w+): Algorithm<u32> = Algorithm \{([^}]+)", catalog):
    fields = dict(re.findall(r"(\w+): (\w+)", body))
    ref = fields["refin"] == "true"
    assert fields["width"] == "32" and fields["refin"] == fields["refout"]
    table = tuple(lane(int(fields["poly"], 0), ref))
    state = int(fields["init"], 0)
    if ref:
        state = reverse(state)
    for b in b"123456789":
        if ref:
            state = (state >> 8) ^ table[(state ^ b) & 255]
        else:
            state = ((state << 8) & mask) ^ table[(state >> 24) ^ b]
    xor = int(fields["xorout"], 0)
    assert state ^ xor == int(fields["check"], 0)
    groups.setdefault(table, []).append((name, xor))

actual = read(0x986340, 2048, ".rodata")
matches = groups[struct.unpack("<256Q", actual)]
assert matches == [("CRC_32_ISO_HDLC", mask), ("CRC_32_JAMCRC", 0)]
print("check vectors", sum(map(len, groups.values())), "distinct lanes", len(groups))
assert len(groups) == 9 and sum(map(len, groups.values())) == 12
packed_hits = {}
for table, names in groups.items():
    packed = struct.pack("<256I", *table)
    wide = struct.pack("<256Q", *table)
    print(",".join(n for n, _ in names), "ELF packed/wide", node.count(packed), node.count(wide))
    if packed in node:
        assert node.count(packed) == 1
        packed_hits[names[0][0]] = packed
    assert node.count(wide) == int(names == matches)
    if names == matches:
        assert packed not in node and node.count(wide) == 1
        print("0x986340 packed-generated", digest(packed), "wide-observed", digest(actual))

windows = json.loads(Path("research/byte-windows/dep-native-libraries-02.json").read_bytes())["windows"]
linked = Path("research/work-items/RE-002-node115-zlib-source-link/linked-code.bin")
code = linked.read_bytes()
assert digest(code) == "ff847a9b469767f6711ab0c38454a21672b5175f3bb474fd687c47fc36800811"
windows += json.loads(Path("research/byte-windows/dep-native-libraries-01.json").read_bytes())["windows"]
for va in (0x630c580, 0x61c21d0, 0x6305940, 0x6305400, 0x63055c0, 0x6305410):
    row, = (w for w in windows if w["start"] == va and w["target"] == "node115")
    src = row["source"]
    if va in (0x630c580, 0x61c21d0):
        build = Path(src["path"]).read_bytes()
    else:
        assert src["path"] == linked.as_posix()
        build = code
    size = row["end"] - va
    candidate = build[src["offset"]:src["offset"] + size]
    target = read(va, size)
    assert digest(candidate) == src["body_sha256"] and digest(target) == row["target_body_sha256"]
    differences = [i for i in range(size) if candidate[i] != target[i]]
    assert not differences
    print(hex(va), row["label"], size, "differences", differences, "both", digest(target))


def edge(ip, prefix, dest, data=None):
    op = bytes.fromhex(prefix)
    size = len(op) + 4
    ins = read(ip, size) if data is None else data
    assert ins.startswith(op)
    resolved = ip + size + struct.unpack("<i", ins[-4:])[0]
    if resolved != dest:
        raise ValueError(f"{ip:#x} resolves to {resolved:#x}, expected {dest:#x}")
    print(f"{ip:#x} {ins.hex()} -> {dest:#x}")


def instruction(ip, hex_bytes):
    expected = bytes.fromhex(hex_bytes)
    assert read(ip, len(expected)) == expected
    print(hex(ip), expected.hex())


assert set(packed_hits) == {"CRC_32_BZIP2", "CRC_32_ISCSI"}
assert read(0x64feea0, 1024, ".data") == packed_hits["CRC_32_BZIP2"]
assert read(0x97dae0, 1024, ".rodata") == packed_hits["CRC_32_ISCSI"]
edge(0x630c598, "4c8d05", 0x64feea0)
instruction(0x630c5ad, "c1e208 c1e818 4431c8 41331480")
edge(0x61c21ef, "488d35", 0x97dae0)
instruction(0x61c2207, "31d0 48c1ea08 0fb6c0 8b0486 4831c2")

# inflate exit: output delta, wrap gate, flags, arguments, shared writeback.
instruction(0x6305fb6, "8b542414 412b542420")
instruction(0x6305fcb, "89d0 4901442428 49014728 41f6471004 7408 85d2")
edge(0x6305fdf, "0f85", 0x6306068)
instruction(0x6306068, "498b742418 458b4f18 4489442414 89542408 498b7f20 4829c6 4585c9 7422")
edge(0x6306086, "e8", 0x63055c0)
edge(0x63060a8, "e8", 0x6305400)
instruction(0x63060b6, "ebdc")
instruction(0x6306094, "49894720 4989442460")
instruction(0x63055c4, "89d2")
edge(0x63055c6, "e9", 0x6305410)
instruction(0x6305414, "4889f8 4889f1 4989d0 4885f6")
edge(0x6305420, "0f84", 0x63055a8)
instruction(0x63055a8, "31c0 c3")
instruction(0x6305426, "f7d0")
edge(0x630543f, "488d35", 0x986340)
instruction(0x6305450, "4889c2 3201 4883c108 0fb6c0 48c1ea08 483314c6")
instruction(0x6305599, "baffffffff 4831d0 c3")

# Change only the rel32 field in memory, retaining a valid sibling call.
bad = read(0x6306086, 1) + struct.pack("<i", 0x6305400 - 0x630608b)
try:
    edge(0x6306086, "e8", 0x63055c0, bad)
except ValueError as error:
    print("REJECT", bad.hex(), error)
else:
    raise AssertionError("accepted swapped checksum")
