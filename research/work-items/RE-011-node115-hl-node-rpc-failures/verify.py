"""Check the #115 bytes behind hl-node's raw-transaction and log-filter failures.

Static reads only. The captured executable is never run.
"""
import hashlib
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SOURCE = ROOT / 'src/evm-rpc/src'
TEXT_DELTA = 0x1000  # .text VA minus file offset; .rodata is identity mapped


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check_target(data):
    """Validate the anchors and return the recovered messages and limits."""
    # Five cmpq $imm32,disp32(%r12). Four `ja` edges and the fall-through of a
    # final `jbe` share the failure corridor at 0x2a2cff5.
    sites = [(0x2a2cfab, 0x410), (0x2a2cfb9, 0x458), (0x2a2cfc7, 0x4a0),
             (0x2a2cfd5, 0x4e8), (0x2a2cfe3, 0x530)]
    limits = []
    for index, (va, slot) in enumerate(sites):
        at = va - TEXT_DELTA
        require(data[at:at + 4] == bytes.fromhex('4981bc24'), f'comparison changed at {va:#x}')
        offset, limit = struct.unpack_from('<II', data, at + 4)
        require(offset == slot, f'filter slot changed at {va:#x}')
        limits.append(limit)
        branch = at + 12
        if index < 4:
            require(data[branch] == 0x77, f'branch changed at {va + 12:#x}')
            require(va + 14 + data[branch + 1] == 0x2a2cff5, 'failure edge moved')
        else:
            require(data[branch:branch + 2] == b'\x0f\x86', 'fifth branch changed')
    require(data[0x2a2cff5 - TEXT_DELTA:][:3] == bytes.fromhex('488d05'), 'limit load changed')
    shown = 0x2a2cffc + struct.unpack_from('<i', data, 0x2a2cff8 - TEXT_DELTA)[0]
    require(struct.unpack_from('<Q', data, shown)[0] == limits[0], 'printed limit differs')

    # Rust 1.95 format template: literal length, literal, then one argument.
    start = 0x433a74
    length = data[start]
    literal = data[start + 1:start + 1 + length]
    require(data[start + 1 + length:start + 3 + length] == b'\xc0\x00', 'template tail changed')
    texts = {'filter': literal.decode()}
    for name, va, size in [('unable', 0x480c7e, 27), ('invalid', 0x480c99, 29)]:
        texts[name] = data[va:va + size].decode()
    return limits, texts


def main():
    data = TARGET.read_bytes()
    require(hashlib.sha256(data).hexdigest() == SHA, 'different target')
    limits, texts = check_target(data)
    require(limits == [1000] * 5, f'limits {limits}')

    limiter = (SOURCE / 'limiter.rs').read_text()
    forwarder = (SOURCE / 'forwarder.rs').read_text()
    require('MAX_FILTER_ITEMS: usize = 1000;' in limiter, 'Rust limit differs')
    require(f'"{texts["filter"].rstrip()}"' in limiter and texts['filter'].endswith(' '),
            'Rust filter message differs')
    for name in ('unable', 'invalid'):
        require(f'"{texts[name]}"' in forwarder, f'Rust {name} message differs')

    # Each single-byte change must be rejected or change a recovered value.
    controls = [0x2a2cfb3 - TEXT_DELTA, 0x2a2cfb7 - TEXT_DELTA, 0x2a2cfb8 - TEXT_DELTA,
                0x2a2cfef - TEXT_DELTA, 0x2a2cff5 - TEXT_DELTA, 0x459c00, 0x433a74, 0x433a80,
                0x480c7e, 0x480c99]
    for offset in controls:
        changed = bytearray(data)
        changed[offset] ^= 1
        try:
            accepted = check_target(changed) == (limits, texts)
        except (ValueError, UnicodeDecodeError, struct.error):
            accepted = False
        require(not accepted, f'corruption accepted at file offset {offset:#x}')
    print(f'target {SHA}')
    print(f'limits {limits}')
    for name, text in sorted(texts.items()):
        print(f'{name}: {text!r}')
    print(f'{len(controls)}/{len(controls)} corruption controls rejected')


if __name__ == '__main__':
    sys.exit(main())
