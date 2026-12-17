#!/usr/bin/env python3
"""Check the node #115 facts behind read precompile 0x080b.

This checks disassembly anchors only. It compares no compiled candidate.
"""
import hashlib
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

TARGET = ROOT / 'artifacts/node/115/hl-node'
TARGET_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TABLE, ROWS, ROW = 0x646e4e0, 21, 32
# One complete FDE.
START, END = 0x38e23a0, 0x38e2e0a
ADDRESS = 0x80b
# Instruction address, bytes, meaning.
ANCHORS = (
    (0x38e24e7, '4181fc0f270000', 'index compared with 9,999'),
    (0x38e24f4, '4d3b6720', 'index compared with the pair count at spot +0x20'),
    (0x38e2505, '48c1e105', 'pair rows are 0x20 bytes'),
    (0x38e2509, '488b1408', 'first token'),
    (0x38e250d, '488b440808', 'second token'),
    (0x38e2536, '4883f901', 'only sides 0 and 1 are outcomes'),
    (0x38e2540, 'b80a000000', 'outcome id times 10'),
    (0x38e2568, '482d001f0afa', 'saturating addition of 100,000,000'),
    (0x38e2586, '4805001f0afa', '100,000,000 taken off again'),
    (0x38e260b, '66c74424206600', 'node error tag 0x66'),
    (0x38e265a, '4d85e4', 'index 0 has a fixed name'),
    (0x38e27e6, '48c70020000000', 'offset of the tuple'),
    (0x38e288d, '4ac704e060000000', 'offset of the name'),
)
# Call site, direct callee or import slot, function the slot selects.
CALLS = (
    (0x38e2410, 0x3896ec0, None),
    (0x38e252b, 0x64e5a60, 0x3c087b0),
    (0x38e2626, 0x46de430, None),
)
# RIP-relative 7-byte loads of text.
TEXTS = ((0x38e2594, b'#'), (0x38e2663, b'@'), (0x38e2725, b'PURR/USD'))
CONTROLS = ('changed_target_rejected', 'wrong_dispatch_rejected', 'wrong_range_rejected',
            'changed_anchor_rejected', 'swapped_tokens_rejected', 'wrong_callee_rejected', 'wrong_text_rejected')


def require(ok, message):
    if not ok:
        raise ValueError(message)


class Image:
    def __init__(self, data):
        require(hashlib.sha256(data).hexdigest() == TARGET_SHA, 'Target digest differs')
        self.data = data
        self.sections = sections(data)
        rows = [s for s in self.sections if s['name'] == '.rela.dyn']
        require(len(rows) == 1, 'Expected one .rela.dyn')
        self.relative = {}
        for at in range(rows[0]['offset'], rows[0]['offset'] + rows[0]['size'], 24):
            slot, info, addend = struct.unpack_from('<QQq', data, at)
            if info & 0xffffffff == 8:
                self.relative[slot] = addend
        self.fdes = {r['start']: r['end'] for r in eh_frame_records(data, self.sections)[1]}

    def read(self, va, size):
        for s in self.sections:
            if s['address'] and s['address'] <= va and va + size <= s['address'] + s['size']:
                at = s['offset'] + va - s['address']
                return self.data[at:at + size]
        raise ValueError(f'Unmapped {va:#x}')


def check_range(image, end=END):
    require(image.fdes.get(START) == end, 'The callback is not one complete FDE')


def check_dispatch(image, address=ADDRESS):
    hits = [TABLE + i * ROW for i in range(ROWS)
            if image.read(TABLE + i * ROW, 20) == address.to_bytes(20, 'big')]
    require(len(hits) == 1 and image.relative.get(hits[0] + 24) == START, 'Dispatch row differs')


def check_anchors(image, anchors=ANCHORS):
    for va, code, meaning in anchors:
        require(image.read(va, len(code) // 2).hex() == code, f'{va:#x} differs: {meaning}')


def check_calls(image, calls=CALLS):
    for va, callee, selected in calls:
        opcode, size = (b'\xe8', 5) if selected is None else (b'\xff\x15', 6)
        code = image.read(va, size)
        require(code.startswith(opcode), f'{va:#x} is not the expected call')
        require(va + size + struct.unpack('<i', code[-4:])[0] == callee, f'Callee at {va:#x} differs')
        require(selected is None or image.relative.get(callee) == selected, f'Slot {callee:#x} differs')


def check_texts(image, texts=TEXTS):
    for va, text in texts:
        code = image.read(va, 7)
        at = va + 7 + struct.unpack('<i', code[-4:])[0]
        require(image.read(at, len(text)) == text, f'Text loaded at {va:#x} differs')


def check(image):
    for step in (check_range, check_dispatch, check_anchors, check_calls, check_texts):
        step(image)


def rejected(action):
    try:
        action()
    except ValueError:
        return True
    return False


def controls(image):
    results = (
        rejected(lambda: Image(image.data[:-1] + bytes([image.data[-1] ^ 1]))),
        rejected(lambda: check_dispatch(image, 0x811)),
        rejected(lambda: check_range(image, END + 6)),
        rejected(lambda: check_anchors(image, ((0x38e24e7, '4181fc10270000', 'limit 10,000'),))),
        rejected(lambda: check_anchors(image, ((0x38e2509, '488b440808', 'tokens swapped'),))),
        rejected(lambda: check_calls(image, ((0x38e252b, 0x64e5a60, 0x3d4eb60),))),
        rejected(lambda: check_texts(image, ((0x38e2594, b'@'),))),
    )
    for name, ok in zip(CONTROLS, results, strict=True):
        require(ok, f'Control failed: {name}')


def main():
    image = Image(TARGET.read_bytes())
    check(image)
    controls(image)
    print(f'PASS {len(ANCHORS)} instructions, '
          f'{len(CALLS)} calls, {len(TEXTS)} texts, {len(CONTROLS)} controls; the body is not matched')


if __name__ == '__main__':
    main()
