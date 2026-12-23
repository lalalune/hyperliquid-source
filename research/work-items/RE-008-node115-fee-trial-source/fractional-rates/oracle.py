"""Independent projection of 5c44b40 and its binary64 helper calls."""
import struct

def convert(n, scale):
    denominator = 10**scale
    q, r = divmod(n, denominator)
    x = float(q)
    if r:
        power = 1.
        factor = 10.
        while scale:
            if scale & 1:
                power *= factor
            scale >>= 1
            factor *= factor
        x += float(r) / float(denominator)
        x = int(x * power + float.fromhex("0x1.fffffffffffffp-2")) / power
    return struct.pack(">d", x).hex()

for text in ["0.10000000000000000", "1844674407370955161.6",
             "7922816251426433759354395033.5", "7.9228162514264337593543950335",
             ".0000000000000000000000000001", "0.1234567890123456789012345678",
             "1234567890123456.75", "0.00000000000000000000001",
             "0.0000000000000000000000000000"]:
    original = len(text.split(".")[1])
    print(text, convert(int(text.replace(".", "")), original))
