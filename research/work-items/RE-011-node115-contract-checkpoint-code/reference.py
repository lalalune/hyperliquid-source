"""Produce independent BLAKE3 XOF vectors for logical code, including empty code."""
from pathlib import Path
import sys
import blake3

assert blake3.__version__ == "1.0.8"
key = bytes(range(32))
cases = [b"", bytes.fromhex("6080"), bytes.fromhex("608000")]
out = "".join(blake3.blake3(key + value).digest(length=2048).hex() + "\n" for value in cases)
path = Path(__file__).with_name("xof.hex")
if sys.argv[1:] == ["--write"]:
    path.write_text(out)
assert path.read_text() == out
print("three independent 2,048-byte XOF vectors reproduced")
