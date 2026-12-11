"""Verify the decoded storage BlockId string decision and its fixed hash reader."""
import hashlib
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import unwind_index
from fde_extents import eh_frame_records
from freeze_snapshot_115 import read_va


def main():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert hashlib.sha256(data).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    sections, index = unwind_index(data)
    indexed = {(row["start"], row["fde"]) for row in index}
    extents = {(row["start"], row["end"]) for row in eh_frame_records(data, sections)[1]
               if (row["start"], row["fde"]) in indexed}
    for start, end, digest in [
        (0x26e32c0, 0x26e41b9, "cb894d9f913796a3190c726ccdfcbd5a93923a8092cfeab14a5c0179bded92e3"),
        (0x2a31740, 0x2a3178d, "5c71912a093ca1856719c73d5eda8fb2cc60c9fa7e01d73ce04ca6e002c95066"),
        (0x167a9c0, 0x167abfb, "3154d2ed5168d9e3ffc358e817ef9342c6e2cc5e3974104eebdbe225d0207e7d"),
    ]:
        assert (start, end) in extents
        assert hashlib.sha256(read_va(data, start, end - start)).hexdigest() == digest

    def relative(site, opcode):
        raw = read_va(data, site, len(opcode) + 4)
        assert raw.startswith(opcode)
        return site + len(raw) + struct.unpack_from("<i", raw, len(opcode))[0]

    rela = next(s for s in sections if s["name"] == ".rela.dyn")
    records = struct.iter_unpack("<QQq", data[rela["offset"]:rela["offset"] + rela["size"]])
    bindings = {slot: value for slot, kind, value in records if kind == 8}
    # Length 66 -> fixed hash; other lengths -> existing number/tag parser.
    assert read_va(data, 0x26e38cf, 6) == bytes.fromhex("4883fa42757c")
    assert relative(0x26e38da, b"\xe8") == 0x2a31740
    assert bindings[relative(0x26e3951, b"\xff\x15")] == 0x143e0e0
    assert read_va(data, 0x2a31750, 6) == bytes.fromhex("41b820000000")
    assert bindings[relative(0x2a31756, b"\xff\x15")] == 0x167a9c0
    # Strip lowercase 0x before checking the supplied output width.
    assert read_va(data, 0x167a9da, 34) == bytes.fromhex(
        "803e30750e807e017875084883c6024883c2fe4889d048d1e84939c00f85a4000000")
    # Each scalar output byte is high_lookup << 4 | low_lookup.
    assert read_va(data, 0x167ab30, 28) == bytes.fromhex(
        "440fb64c16ff470fb60c3141c0e104440fb61416470a0c3244880c01")
    table = read_va(data, relative(0x167aaae, b"\x4c\x8d\x35"), 256)
    alphabet = b"0123456789abcdef"
    expected = bytes(alphabet.index(bytes([i]).lower()) if bytes([i]).lower() in alphabet else 255
                     for i in range(256))
    assert table == expected
    assert read_va(data, 0x167ab95, 6) == bytes.fromhex("c70703000000")
    assert read_va(data, 0x2a3175c, 6) == bytes.fromhex("833c24037516")
    assert read_va(data, 0x2a31762, 20) == bytes.fromhex("0f104424100f104c24200f114b110f11430131c0")
    assert read_va(data, 0x26e393a, 7) == bytes.fromhex("31d2b00280fa02")
    print("3 indexed extents, hash and number dispatch, fixed output width, and all 256 nibble entries verified")


if __name__ == "__main__":
    main()
