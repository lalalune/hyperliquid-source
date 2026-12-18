"""Check the one emitted error through the #115 drop dispatch, statically."""
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.with_name("RE-004-node115-spot-trigger-removal")))
from census import check, ref, views

image = ref.x.load_image(expected=views.DIGEST)
print(views.DIGEST)
check(image.exact_fde(0x2df6730) == (0x2df6730, 0x2df6918), "drop extent")


def require(va, expected):
    raw = ref.blob_at(image, va, len(bytes.fromhex(expected)))
    check(raw == bytes.fromhex(expected), hex(va))
    print(hex(va), raw.hex())
    return raw


# mov word [r15+16],212. The signal transfer of all 112 bytes is
# checked separately by join.join, including the direct drop call.
write = require(0x2d2d616, "6641c74710d400")
call = require(0x2d32baa, "e8813b0c00")
check(0x2d32baf + struct.unpack_from("<i", call, 1)[0] == 0x2df6730, "call")
# movzx eax,word [rdi], signed upper split 239, subtract 61, unsigned
# range 0..155, RIP-relative signed dword table then add base and jump.
code = require(0x2df6730, "415653500fb7073def0000007f2e83c0c33d9b0000000f8783010000"
                         "488d0db5ef81fd486304814801c8ffe0")
table = 0x2df6753 + struct.unpack_from("<i", code, 31)[0]
check(table == 0x615708, "table")
require(0x2df68cf, "4883c4085b415ec3")


def branch(tag):
    check(61 <= tag <= 216, "outside table")
    at = table + 4 * (tag - 61)
    word = ref.blob_at(image, at, 4)
    dest = table + struct.unpack("<i", word)[0]
    print(tag, hex(at), word.hex(), hex(dest))
    return dest


check(branch(int.from_bytes(write[-2:], "little")) == 0x2df68cf, "miss epilogue")
check(branch(61) == 0x2df67f6 and branch(216) == 0x2df68bd, "distinct end cases")
