"""Reuse the pinned caller checks and offline build from the preceding packet."""
import sys
from pathlib import Path
from hashlib import sha256

packet = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(packet.parent / "epoch-fallback"))
from replay import image, replay

def authentic(data):
    return sha256(data).hexdigest() == "70481293d13085cbfa4e05a5c62cc84d03bd06f50cb05b7c009b09723aa068f2"

clock = bytearray(image[0x1627d60-4096:0x1627e55-4096])
assert authentic(clock)
clock[0x1627ddb-0x1627d60] ^= 1
assert not authentic(clock)
print("clock FDE authenticated, mutated second limit rejected")
replay(packet, ("parsed_stamp",))
