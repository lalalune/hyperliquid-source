"""Prepare a #115 ELF for placement with the complete four functions held out."""
from hashlib import sha256
from pathlib import Path
import sys

sys.path.insert(0, 'research/work-items/RE-006-node115-transport-4of4-dec24-raw-equal-wave1')
import placer

uc = placer.uc
PACKET = Path(__file__).resolve().parent
WINDOWS = {0x2c6fa00: 940, 0x2c6fdb0: 940, 0x46aa470: 246, 0x2dabca0: 471}
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(blob):
    return sha256(blob).hexdigest()


def blinded(fill=0xcc):
    raw = Path(uc.TARGET).read_bytes()
    require(digest(raw) == DIGEST, 'expected Linux x86-64 #115')
    text, = (s for s in uc.sections(raw) if s['name'] == '.text')
    data = bytearray(raw)
    del raw
    hidden = []
    for start, n in WINDOWS.items():
        offset = start - text['address']
        require(0 <= offset <= text['size'] - n, 'window outside .text')
        pos = text['offset'] + offset
        data[pos:pos+n] = bytes([fill]) * n
        hidden.append((start, start + n))
    image = uc.Image(bytes(data), uc.TARGET_NAMES)
    del data
    for start, end in hidden:
        require(image.fdes[start]['end'] == end, 'window is not the complete FDE')
        require(image.body(start, end - start) == bytes([fill]) * (end - start), 'incomplete holdout')
    # The image and all content indices see only the blinded bytes.
    return placer.Node(image, hidden)
