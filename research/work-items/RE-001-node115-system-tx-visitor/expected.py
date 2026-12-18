"""Follow the expected-type vtables from three #115 byte error paths."""
import hashlib
from io import BytesIO
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ROOT = Path(__file__).resolve().parents[3]
data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
if hashlib.sha256(data).hexdigest() != DIGEST:
    raise ValueError("wrong target")
elf = ELFFile(BytesIO(data))
relative = {a: v for a, k, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
            if k == 8}


def read(a, n):
    pos, = elf.address_offsets(a)
    return data[pos:pos+n]


def check(call, helper, load, table, formatter, text, name):
    def rel32(a, prefix, dest):
        inst = read(a, len(prefix)+4)
        if not inst.startswith(prefix) or a+len(inst)+struct.unpack_from("<i", inst, len(prefix))[0] != dest:
            raise ValueError("wrong destination")

    rel32(call, b"\xe8", helper)
    rel32(load, b"\x48\x8d\x05", table)
    if read(table, 32) != struct.pack("<4Q", 0, 0, 1, 0) or relative[table+24] != formatter:
        raise ValueError("expected formatter slot")
    if read(formatter, 11) != bytes.fromhex("488b3e488b4608488b4018"):
        raise ValueError("formatter dispatch")
    rel32(formatter+11, b"\x48\x8d\x35", text)
    if (read(formatter+18, 7) != b"\xba"+struct.pack("<I", len(name))+b"\xff\xe0"
            or read(text, len(name)) != name):
        raise ValueError("expected text")


print("RE-001 #3929 #115", DIGEST)
for row in [
    (0x267fe4e, 0x2d23580, 0x2d235a4, 0x644faf8, 0x2d4a6f0, 0x7c35d8, b"struct SystemTxWire"),
    (0x268a322, 0x2405aa0, 0x2405ac4, 0x642ec98, 0x24202c0, 0x5ed2ac, b"enum Entry"),
    (0x2681632, 0x2405f00, 0x2405f24, 0x642ed18, 0x24202c0, 0x5ed2ac, b"enum Entry"),
]:
    check(*row)
    for i in (1, 4, 6):
        bad = list(row)
        bad[i] = bad[i]+1 if i != 6 else b"X"+bad[i][1:]
        try:
            check(*bad)
        except ValueError:
            continue
        raise ValueError("accepted wrong callee, formatter or literal")
    print(*(hex(v) for v in row[:-1]), row[-1].decode(), "3 controls passed")
