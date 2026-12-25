"""Static #115 gzip header attribution and independent vendored CRC comparator."""
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
from struct import pack, unpack, unpack_from
import subprocess
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("requires assertions")

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VENDOR = Path("src/node115-db/vendor")
PACKET = Path(__file__).resolve().parent
MASK = 0xffffffff


def digest(data):
    return sha256(data).hexdigest()


def comparator():
    # Direct rlibs keep Cargo resolution and build scripts out of the test.
    with TemporaryDirectory(dir="work") as tmp:
        env = dict(os.environ, TMPDIR=str(Path(tmp).absolute()))
        rust = ["rustc", "--target", "x86_64-unknown-linux-gnu",
                "-L", tmp, "--out-dir", tmp]
        for name, folder, edition, extra in [
            ("crc_catalog", "crc-catalog-2.5.0", "2018", []),
            ("crc", "crc-3.4.0", "2021", ["--extern", "crc_catalog"]),
        ]:
            subprocess.run(rust + ["--crate-name", name, "--crate-type", "rlib",
                                   "--edition", edition, *extra, VENDOR / folder / "src/lib.rs"],
                           env=env, check=True)
        subprocess.run(rust + ["--edition", "2021", "--crate-type", "lib", "--emit=obj",
                               "--extern", "crc", PACKET / "probe.rs"],
                       env=env, check=True)
        with (Path(tmp) / "probe.o").open("rb") as obj:
            return ELFFile(obj).get_section_by_name(".crc_probe").data()


node = Path("artifacts/node/115/hl-node").read_bytes()
assert digest(node) == TARGET
print("RE-002 #3929 node115", TARGET)
print("python3 -B research/work-items/RE-002-node115-local23-crc-proof/verify.py")
elf = ELFFile(BytesIO(node))
assert elf["e_machine"] == "EM_X86_64" and elf.little_endian


def read(va, size, section=".text"):
    sec = elf.get_section_by_name(section)
    delta = va - sec["sh_addr"]
    assert 0 <= delta and delta + size <= sec["sh_size"]
    offset = sec["sh_offset"] + delta
    return node[offset:offset + size]


catalogue = Path("research/byte-windows/dep-native-libraries-02.json")
rows = json.loads(catalogue.read_bytes())["windows"]
for start, size in [(0x6305940, 8948), (0x63055c0, 11), (0x6305410, 424)]:
    row, = [r for r in rows if r["start"] == start and r["target"] == "node115"]
    source = row["source"]
    assert source["length"] == row["end"] - start == size
    off = source["offset"]
    linked = Path(source["path"]).read_bytes()[off:off + size]
    actual = read(start, size)
    assert digest(linked) == source["body_sha256"]
    assert digest(actual) == row["target_body_sha256"]
    differences = [i for i in range(size) if actual[i] != linked[i]]
    print(hex(start), row["label"], size, "target", digest(actual),
          "source", digest(linked), "raw_diff", differences)
    assert not differences

result = comparator()
assert len(result) == 1036
packed = result[:1024]
empty, check, expected = unpack("<3I", result[1024:])
assert (empty, check) == (0, 0xcbf43926)
wide = pack("<256Q", *unpack("<256I", packed))
assert node.count(packed) == 0 and node.count(wide) == 1
print("crc 3.4.0 ISO_HDLC empty=%08x check=%08x" % (empty, check))
print("u32", digest(packed), "ELF hits 0 | widened u64", digest(wide), "ELF hits 1")


def block(va, end):
    data = read(va, end - va)
    print(hex(va), data.hex())
    return data


def relative(va, prefix):
    op = bytes.fromhex(prefix)
    insn = read(va, len(op) + 4)
    assert insn.startswith(op)
    return va + len(insn) + unpack_from("<i", insn, len(op))[0]


# Compare/test, conditional branch, optional wbits initialization, reset.
gate = block(0x6307169, 0x630717a)
assert gate[:7].hex() == "a802740d4981fe"
magic = unpack_from("<I", gate, 7)[0]
assert magic == 0x8b1f and relative(0x6307174, "0f84") == 0x6307966
header = block(0x6307966, 0x63079c2)
assert header[:21].hex() == "41837f3800750841c747380f00000031d231f631ff"
assert header[21:36].hex() == "44895c24304c894424384531f631db"
for call in (0x630798a, 0x63079a7):
    assert relative(call, "e8") == 0x63055c0
assert header[41:56].hex() == "488d742454ba0200000066c7442454"
payload = header[56:58]
assert header[58:65].hex() == "498947204889c7"
assert header[70:].hex() == "4c8b6c2438448b5c243041c74708353f000049894720"
assert block(0x63055c0, 0x63055cb)[:6].hex() == "f30f1efa89d2"
assert relative(0x63055c6, "e9") == 0x6305410

# Null returns zero. Non-null length 2 takes the short tail.
entry = block(0x6305410, 0x6305432)
assert entry[:16].hex() == "f30f1efa4889f84889f14989d04885f6"
assert relative(0x6305420, "0f84") == 0x63055a8
assert read(0x63055a8, 3).hex() == "31c0c3"
assert entry[22:28].hex() == "f7d04883fa07"
assert relative(0x630542c, "0f86") == 0x63055b0
assert read(0x63055b0, 3).hex() == "4889f7"
assert relative(0x63055b3, "e9") == 0x63054e8
tail = block(0x63054e8, 0x630552c)
assert tail[:14].hex() == "4d85c00f84a80000004889c13207"
table = relative(0x63054f6, "488d15")
assert table == 0x986340 and read(table, 2048, ".rodata") == wide
assert tail[21:39].hex() == "0fb6c048c1e90848330cc24889c84983f801"
assert relative(0x630550f, "0f84") == 0x6305599
assert tail[45:].hex() == "32470148c1e9080fb6c048330cc24889c84983f802746d"
assert 0x630552c + tail[-1] == 0x6305599
assert block(0x6305599, 0x63055a2).hex() == "baffffffff4831d0c3"


def fold(data, stride=8):
    state = MASK
    for byte in data:
        index = (state ^ byte) & 255
        address = table + stride * index
        word, = unpack("<Q", read(address, 8, ".rodata"))
        state = (state >> 8) ^ word
        print("byte=%02x index=%02x va=%#x word=%08x state=%08x" %
              (byte, index, address, word, state))
    return state ^ MASK


assert payload == pack("<H", magic)
value = fold(payload)
assert value == expected
print("header=%s state+0x20=%08x Rust=%08x" % (payload.hex(), value, expected))
# Perturb the immediate alone, preserving the guard and the Rust oracle.
bad = bytes([payload[0] ^ 1, payload[1]])
wrong = fold(bad)
assert wrong != expected
print("control header=%s checksum=%08x rejected" % (bad.hex(), wrong))
# SIB c2 -> 82 changes both indexed loads from scale 8 to scale 4.
wrong_stride = fold(payload, stride=4)
assert wrong_stride != expected
print("control scale=4 qword result=%016x rejected" % wrong_stride)
