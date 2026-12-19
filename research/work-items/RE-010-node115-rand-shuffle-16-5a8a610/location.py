"""Print the panic Location (file, line, column) that the bounds-check operands of 0x5a8a610 link to."""
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import load_image

image = load_image(expected="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
relative = image.relative()
for address in (0x64B9330,):
    length, line, column = struct.unpack_from("<QII", image.blob, image.offset(address) + 8)
    at = image.offset(relative[address])
    print(hex(address), bytes(image.blob[at:at + length]).decode(), line, column)
