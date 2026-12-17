"""RE-009 static #115 archive-prune caller to collector. Run at repo root."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess

if not __debug__:
    raise SystemExit("assertions required: remove -O / PYTHONOPTIMIZE")

NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
IDENTITY = Path(__file__).resolve().parents[2] / "RE-009-node115-abci-maintenance-identity"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def check_wiring(code):
    def expect(va, hex_bytes):
        wanted = bytes.fromhex(hex_bytes)
        off = va - 0x1000
        assert code[off:off + len(wanted)] == wanted, hex(va)

    # Current height / decimal lookup, equality, miss loop and saved hit.
    expect(0x38c59b8, "4d8b5518")
    expect(0x38c5a78, "4c89942420010000")
    expect(0x38c5b4e, "ff15fc9fc102")
    expect(0x38c5b79, "85c0750aeb7e")
    expect(0x38c5bf2, "0f85c0fdffff e93d020000")
    expect(0x38c5c16, "488b842420010000 4889842438010000")
    # After each marker probe the cursor has already moved one row.
    expect(0x38c5cc0, "ff158aacc102 4189c7")
    expect(0x38c5c50, "4983c520 4584ff")
    expect(0x38c5c64, "0f852e030000")
    expect(0x38c5f98, "4a8b442bf8")
    expect(0x38c5fac, "4889842440010000")
    expect(0x38c6036, "ff1514a9c102 4189c7")
    expect(0x38c5fd0, "4983c5e0 4883c520 4584ff")
    expect(0x38c5fe0, "0f8507010000")
    expect(0x38c60ed, "498b4538 4889842448010000")
    expect(0x38c6156, "488db42450010000 e83d7b4900")
    # Decode the caller's LEA/store pairs into offsets relative to RSI.
    slots = {}
    for pc in (0x38c6121, 0x38c6131, 0x38c6141):
        expect(pc, "488d8424")
        expect(pc + 8, "48898424")
        source, dest = struct.unpack_from("<I4xI", code, pc + 4 - 0x1000)
        slots[dest - 0x150] = source
    assert slots == {0x20: 0x140, 0x28: 0x138, 0x30: 0x148}
    expect(0x3d5dcd6, "488b4620 48890424 488b4628 4889442450 488b4630 4889442448")
    expect(0x3d5de80, "488b442450 4c3b28 7326 488b0424 4c3b28 721d 488b442448 4c3b28 0f865ffeffff")
    return slots


def saved_body(elf, record, binary):
    # Recount the previously bound fields only. No fresh object build.
    data = json.loads((IDENTITY / record).read_text())
    assert data["target_sha256"] == SHA
    row, = data["records"]
    native = elf[row["start"] - 4096:row["end"] - 4096]
    source = (IDENTITY / binary).read_bytes()
    assert digest(native) == row["target_body_sha256"]
    assert digest(source) == row["source_body_sha256"]
    assert len(native) == len(source)
    mask = set()
    for field in row["relocations"]:
        assert field["width"] == 4 and field["kind"] in (2, 4, 9)
        mask.update(range(field["offset"], field["offset"] + 4))
    assert len(mask) == 4 * len(row["relocations"]) and max(mask) < len(native)
    diff = {i for i, b in enumerate(source) if b != native[i]}
    assert diff <= mask
    print(record, "saved raw", len(native) - len(diff), "/", len(native),
          "outside RELA", len(native) - len(mask), "equal")


elf = bytearray(NODE.read_bytes())
assert digest(elf) == SHA
print("RE-009 Linux x86-64 #115", SHA)
saved_body(elf, "compiled.json", "bodies.bin")
saved_body(elf, "collector.json", "collector.bin")
assert elf[0x46ea12:0x46ea12 + 200] == b"".join(b"%02d" % i for i in range(100))
assert elf[0x43aa84:0x43aa89] == b"\xc0\x01/\xc0\0"
for off, slot, target in [(0xbc178, 0x648b938, 0x7d2298), (0x138450, 0x64e0950, 0x1500d20)]:
    assert struct.unpack_from("<QQq", elf, off) == (slot, 8, target)
    print("RELA", hex(off), hex(slot), "->", hex(target))
assert struct.unpack_from("<Q", elf, 0x648b940 - 8192) == (12,)
assert elf[0x7d2298:0x7d22a4] == b"TAR_COMPLETE"
for va in (0x4470e2, 0x445f13):
    print(hex(va), bytes(elf[va:va + elf[va] + 3]))
relocs = subprocess.check_output(["readelf", "-Wr", NODE], text=True)
line, = (s for s in relocs.splitlines() if s.startswith("00000000064dfb50 "))
assert "R_X86_64_GLOB_DAT" in line and "memcmp@" in line
print(line)
# Linked .text VAs are file offsets + 0x1000.
print("RSI offset -> caller stack", {hex(k): hex(v) for k, v in check_wiring(elf).items()})
for va in (0x38c5b7b, 0x38c5f9c, 0x38c60f0, 0x38c6135, 0x38c615f, 0x3d5de9c):
    elf[va - 0x1000] ^= 1
    try:
        check_wiring(elf)
    except AssertionError:
        print("rejected bit flip", hex(va))
    else:
        raise AssertionError(hex(va))
    elf[va - 0x1000] ^= 1

# Raw selected instructions. Drop objdump's unrelated nearest-symbol annotations.
for start, end in [
    (0x38c594d, 0x38c59df), (0x38c59f0, 0x38c5a3c), (0x38c5a75, 0x38c5a80),
    (0x38c5ae7, 0x38c5b0e), (0x38c5b39, 0x38c5bad), (0x38c5bcd, 0x38c5bfd),
    (0x38c5c16, 0x38c5cef), (0x38c5e53, 0x38c5e64), (0x38c5f94, 0x38c6059),
    (0x38c6072, 0x38c6083), (0x38c60ed, 0x38c6163), (0x38c63f5, 0x38c6448),
    (0x38c64ac, 0x38c64bf), (0x4373d47, 0x4373d51), (0x4373d94, 0x4373d9b),
    (0x43cd590, 0x43cd5a4), (0x46dd7f0, 0x46dd803), (0x3d5dcd6, 0x3d5dcf0), (0x3d5dde5, 0x3d5ddfa),
    (0x3d5de80, 0x3d5dea1),
]:
    output = subprocess.check_output(["objdump", "-wMintel", "-d", f"--start-address={start}",
                                      f"--stop-address={end}", NODE], text=True)
    for line in output.splitlines():
        if line.startswith(" ") and ":\t" in line:
            print(line.split(" <")[0])
