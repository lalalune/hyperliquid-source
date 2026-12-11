"""Regenerate direct-set expectations using MessagePack for Python 1.1.2."""
from pathlib import Path
import sys

try:
    import msgpack
except ModuleNotFoundError:
    from pip._vendor import msgpack

assert msgpack.version == (1, 1, 2)
packer = msgpack.Packer(use_bin_type=True)
def fields(number, suffix):
    return {
        "outcome": number,
        "settleFraction": "0." + suffix,
        "details": "前" + suffix,
        "nameAndDescription": ["n" + suffix, "d" + suffix],
        "sideNames": ["yes" + suffix, "no" + suffix],
    }
rows = [fields(128, "1"), fields(65536, "2")]
lines = [packer.pack([list(row.values()) for row in rows]).hex(), packer.pack(rows).hex()]
lines += [packer.pack_array_header(count).hex() for count in [0, 1, 15, 16, 65535, 65536]]
out = "\n".join(lines) + "\n"
dest = Path(__file__).with_name("oracle.hex")
if sys.argv[1:] == ["--write"]:
    dest.write_text(out)
assert dest.read_text() == out
print("two complete ordered sets and six independent array headers reproduced")
