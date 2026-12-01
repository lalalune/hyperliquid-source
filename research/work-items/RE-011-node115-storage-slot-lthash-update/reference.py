"""Independently encode two slot values and compare their full BLAKE3 XOFs."""
from pathlib import Path
from blake3 import blake3

def reference():
    address = bytes(range(20))
    slot = int.from_bytes(bytes(range(32)), "little")
    old = bytes(range(31,-1,-1))
    new = bytes(range(32))
    output = []
    for value in (old, new):
        scalar = int.from_bytes(value, "little")
        encoded = address + slot.to_bytes(32,"big") + scalar.to_bytes(32,"big")
        output.append((encoded.hex(),blake3(encoded).digest(length=2048).hex()))
    return "".join(f"{body} {xof}\n" for body,xof in output)

if __name__ == "__main__":
    assert reference() == Path(__file__).with_name("expected.tsv").read_text()
    print("two 84-byte preimages and two complete 2048-byte BLAKE3 XOFs matched")
