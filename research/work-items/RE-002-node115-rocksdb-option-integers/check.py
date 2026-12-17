"""Offline #115 option dispatch and integer formatting checks."""
import hashlib
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
ELF = ROOT / 'artifacts/node/115/hl-node'
data = ELF.read_bytes()
target = hashlib.sha256(data).hexdigest()
assert target == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('Linux x86-64 node #115', target)
sys.path.insert(0, str(ROOT / "tools"))
import cfoptions_maps_115 as cf
import optiontypeinfo_maps_115 as db


def listing(start, end):
    return subprocess.check_output([
        "objdump", "-d", "-Mintel", "--no-show-raw-insn",
        "--start-address=" + hex(start), "--stop-address=" + hex(end), str(ELF)
    ], text=True)


def addresses(table, count):
    # Both jump tables are in the first, zero-based read-only load.
    phoff, = struct.unpack_from("<Q", data, 32)
    size, num = struct.unpack_from("<HH", data, 54)
    loads = [struct.unpack_from("<IIQQQQ", data, phoff + i * size) for i in range(num)]
    assert any(kind == 1 and off == va == 0 and table + 4 * count <= length
               for kind, flags, off, va, pa, length in loads)
    return [table + n for n in struct.unpack_from("<" + str(count) + "i", data, table)]


parse = addresses(0x9786b4, 9)
serialize = addresses(0x978650, 9)
assert parse == [0x60bf3a0, 0x60bf393, 0x60bf386, 0x60bf371, 0x60bf278,
                 0x60bf2a5, 0x60bf278, 0x60bf3f6, 0x60bf3ec]
assert serialize == [0x60bab78, 0x60ba678, 0x60ba678, 0x60ba8a8, 0x60baf78,
                     0x60baf60, 0x60bad90, 0x60babb0, 0x60ba6b0]
print("Parse", *map(hex, parse))
print("Serialize", *map(hex, serialize))
assert "9786b4" in listing(0x60bedc0, 0x60bf5bc)
dispatch = listing(0x60ba600, 0x60bb855)
for op in ("978650", "shr    r14,0x3f", "cmovs  r12,rax", "call   5f06bb0"):
    assert op in dispatch, op
signed = listing(0x5f06bb0, 0x5f06c20)
assert "shr    ecx,0x1f" in signed and "cmovs  ebp,esi" in signed
numeric = listing(0x61d1540, 0x61d1f40)
for op in ("61d1c5b:\tshr    rdx,0x20", "61d1855:\tshr    rcx,0x20",
           "61d1859:\tjne    61d17f6", "__isoc23_strtoull@plt", "__isoc23_strtoll@plt",
           "61d195f:\tcmp    ecx,0x22", "61d15ff:\tcmp    ecx,0x22", "61d1c4a:\tcmp    ecx,0x22"):
    assert op in numeric, op
for base, default in [(0x97e998, 0x61d1688), (0x97ea50, 0x61d19e8)]:
    dest = {chr(71+i): v for i, v in enumerate(addresses(base, 46)) if v != default}
    assert set(dest) == set("KkMmGgTt")
    for letter, shift in zip("KMGT", (10, 20, 30, 40)):
        assert dest[letter] == dest[letter.lower()]
        assert f"{dest[letter]:x}:\tshl    r15,{shift:#x}" in numeric
    print(hex(base), {k: hex(v) for k, v in dest.items()})


class OtherInt(int):
    pass


def check_storage(kind, emit):
    width = 4 if kind in (1, 2, 4, 6) else 8
    count = 0
    for value in (-1, 0, 1, 256, -256, 2**31, 2**32-1, 2**32, 2**63,
                  2**64-1, 2**64, 2**127+7):
        raw = value.to_bytes(17, "little", signed=True)
        expected = str(int.from_bytes(raw[:width], "little", signed=kind in (1, 2, 3)))
        if kind == 0:
            expected = "true" if raw[0] else "false"
        assert emit(value) == expected, (kind, value, expected)
        count += 1
    for bad in (1.25, OtherInt(3), "1") + (() if kind == 0 else (True,)):
        reject(emit, bad)
        count += 1
    return count


def reject(fn, value):
    try:
        fn(value)
    except (ValueError, TypeError):
        return
    raise AssertionError(("accepted", value))


def cf_checks():
    count = 0
    for (section, key), entry in cf.ENTRIES.items():
        kind = entry["type"]
        if entry["verification"] == 4:
            assert cf.serialize_section(section, {key: object()}) == ""
            count += 1
            continue
        if kind not in (0, 1, 3, 4, 6, 7, 8):
            continue

        def emit(value):
            return cf.serialize_section(section, {key: value}).split("=", 1)[1].strip()

        count += check_storage(kind, emit)
        if kind == 0:
            continue

        def read(value):
            return cf.parse_section(section, f"{key}={value}")[0][key]

        bits = 32 if kind in (1, 4, 6) else 64
        sign = kind in (1, 3)
        lo = -(1 << (bits-1)) if sign else 0
        hi = (1 << (bits-int(sign))) - 1
        for value in (lo, hi, 1):
            assert read(value) == value
        for value in (hi+1, "oops", "+", lo-1 if bits == 32 or sign else -(1 << 64)):
            reject(read, value)
        count += 7
        if kind in (7, 8):
            assert read("-1") == 2**64 - 1
            count += 1
    return count


def db_checks():
    count = 0
    for section in ("mutable", "dboptions"):
        for key, offset, kind, verification, flags, enum in db.entries(section):
            if verification == 4:
                assert db.serialize({"mutable": {}, "dboptions": {}}, key) is None
                count += 1
            elif kind in (0, 1, 2, 3, 4, 6, 7, 8):
                def emit(value):
                    obj = {"mutable": {}, "dboptions": {}}
                    obj[section][offset] = value
                    return db.serialize(obj, key)

                count += check_storage(kind, emit)
    # Only the generic dispatch is tested here. These maps lack codes 2 and 3.
    from unittest.mock import patch
    for kind, bits in ((2, 32), (3, 64)):
        entry = ("mutable", ("mock", 0, kind, 0, 0, None))
        with patch.object(db, "lookup", return_value=entry):
            count += check_storage(kind, lambda v: db.serialize({"mutable": {0: v}}, "mock"))
            for value in (-1, -(1 << (bits-1))):
                assert db._parse_scalar(kind, str(value)) == value
            reject(lambda v: db._parse_scalar(kind, v), str(1 << (bits-1)))
            count += 3
    return count


if __name__ == "__main__":
    print("Column family checks", cf_checks())
    print("Database and generic checks", db_checks())
