"""Authenticate the Linux node and erase withheld FDEs in memory."""
import hashlib
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path.cwd() / 'tools'))
import unwind_compare_115 as elf

TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SITES = {0x35c31a0: 94, 0x430a160: 190, 0x44e7560: 273, 0x44f3030: 190, 0x46f5490: 101}
WITHHOLD = {**SITES, 0x2600ae0: 101, 0x2600b50: 101}
HERE = Path(__file__).resolve().parent
GROUPS = Path('research/work-items/RE-002-node115-elf-root-groups/groups.rs')


def need(ok, why):
    if not ok:
        raise ValueError(why)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def load_image(fill=0):
    data = Path(elf.TARGET).read_bytes()
    need(digest(data) == elf.SHA256 == TARGET, 'target')
    # Image parses sections, unwind metadata and dynamic references, not .text.
    image = elf.Image(data, elf.TARGET_NAMES)
    erased = bytearray(data)
    del data
    for p in WITHHOLD:
        n = image.fdes.pop(p)['end'] - p
        need(n == WITHHOLD[p], 'FDE range')
        start = image._offset('.text', p)
        erased[start:start+n] = bytes([fill]) * n
    # The remaining lookup needs only parsed peer boundaries. Remove all
    # raw unwind and exception data as well, including all index entries.
    for name in ('.eh_frame', '.eh_frame_hdr', '.gcc_except_table'):
        sec = image.secs[name]
        start, n = sec['offset'], sec['size']
        erased[start:start+n] = bytes([fill]) * n
    image._frames.clear()
    image.cies.clear()
    image.data = bytes(erased)
    for p in WITHHOLD:
        need(image.body(p, WITHHOLD[p]) == bytes([fill]) * WITHHOLD[p] and p not in image.fdes, 'erase')
    return image


def section(image, name):
    s = image.secs[name]
    return image.data[s['offset']:s['offset'] + s['size']]


def body(image, a):
    return image.body(a, image.fdes[a]['end'] - a)


def relative(image):
    return {p: v for p, kind, v in struct.iter_unpack('<QQq', section(image, '.rela.dyn')) if kind == 8}


def disp(code, start, pos):
    return start + pos + 4 + struct.unpack_from('<i', code, pos)[0]


def shape(code, offsets):
    normalized = bytearray(code)
    for p in offsets:
        need(p >= 0 and p+4 <= len(code), 'relocation outside body')
        normalized[p:p+4] = bytes(4)
    return digest(normalized)
