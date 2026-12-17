"""Reproduce a non-symmetric account element with python-blake3 1.0.8."""
import sys
from pathlib import Path
import blake3

assert blake3.__version__ == "1.0.8"
address = bytes(range(20))
balance = int.from_bytes(bytes(range(32, 64)), "little")
nonce = int.from_bytes(bytes(range(96, 104)), "little")
code_hash = bytes(range(64, 96))
element = address + balance.to_bytes(32, "big") + nonce.to_bytes(8, "big") + code_hash
xof = blake3.blake3(element).digest(length=2048)
path = Path(__file__).with_name("account-xof.hex")
if sys.argv[1:] == ["--write"]:
    path.write_text(xof.hex() + "\n")
assert xof.hex() == path.read_text().strip()
print("independent 92-byte account preimage and 2048-byte XOF reproduced")
