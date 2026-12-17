"""Selected #115 block response windows, using the parent packet comparator."""
import hashlib
from pathlib import Path
import sys

sys.path[:0] = [str(Path(__file__).resolve().parents[1]), "tools"]
from verify import DIGEST, expect_equal, verify_windows
from freeze_snapshot_115 import read_va

blob = Path("artifacts/node/115/hl-node").read_bytes()
expect_equal(hashlib.sha256(blob).hexdigest(), DIGEST, "node #115")
print(DIGEST)
windows = {
    0x299E2B7: "4889dfe8d1d693ff",
    0x22DB99A: "4889fb",
    0x22DBC3A: "488d43104883380074294889442408488d3587ee30fe488d7c2410488d4c2408ba0b000000e80c292300",
    0x22DBC6D: "488d4320488338007429",
    0x5EAAD7: b"blobGasUsedexcessBlobGas".hex(),
    0x250E58A: "4889cb",
    0x250E5E8: "488b3b4c89f65b415c415d415e415fe924934500",
    0x2967928: "833f017574488b4708",
    0x2967949: "488d05905309004889442420488d35c42dae03488d157fa8c9fd",
    0x296796D: "ff157d7db703",
    0x2967988: "e8d377c5ff",
    0x25BF177: "488d35ce2203feba01000000e8e83dd3ff",
    0x25BF264: "488d35e12103feba010000004889dfe8f83cd3ff",
    0x5F144C: "22",
    0x29FCCE4: "488b074531c9488d0d4f90a5fd",
    0x29FCD00: "89c283e20f48c1e8040fb6140a4288540c1749ffc94885c075e6",
    0x29FCD25: "488d15a1c3a7fdb9020000004889f7be01000000ff15c12cae03",
}
expected = {va: bytes.fromhex(value) for va, value in windows.items()}
verify_windows(lambda va, n: read_va(blob, va, n), expected)
for va, data in expected.items():
    print(hex(va), data.hex())
for va, index in [(0x22DBC3A, 3), (0x22DBC3A, 8), (0x5EAAD7, 0), (0x2967928, 8)]:
    altered = bytearray(expected[va])
    altered[index] ^= 1
    try:
        verify_windows(lambda address, n: altered, {va: expected[va]})
    except ValueError as error:
        print("rejected", hex(va + index), error)
    else:
        raise ValueError("accepted changed window")
