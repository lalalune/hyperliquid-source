"""Extract static xrefs from the authenticated #115 FDEs. Never execute the image."""
import hashlib
import json
import struct
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-fde-component-ownership'))
from ownership import Image, TARGET, RIP, load_fdes, SHA


def scan(image, start, end, decoder):
    offset = image.offset(start)
    body = image.data[offset:offset + end - start]
    normalized = bytearray(body)
    refs = []
    stop = start
    for pc, size, op, args in decoder.disasm_lite(body, start):
        stop = pc + size
        branch = op == 'call' or op.startswith('j')
        site = pc - start
        if branch and args.startswith('0x'):
            dst = int(args, 16)
            if start <= dst < end:
                continue
            kind = 'call' if op == 'call' else 'jump'
        else:
            match = RIP.search(args)
            if not match:
                if branch:
                    refs.append((site, 'indirect', 0))
                continue
            delta = int(match[2], 0)
            dst = stop + (delta if match[1] == '+' else -delta)
            kind = 'branch_slot' if branch else 'lea' if op == 'lea' else 'mem'
        # Only for finding candidate siblings. Include the full destination
        # vector in the stricter key. Never mask a byte in a comparison.
        if -(1 << 31) <= dst - stop < 1 << 31:
            field = struct.pack('<i', dst - stop)
            if size >= 5 and body[stop-start-4:stop-start] == field:
                normalized[stop-start-4:stop-start] = bytes(4)
        refs.append((site, kind, dst))
    if stop != end:
        raise ValueError(f'incomplete decode at {stop:#x}')
    return [start, end, hashlib.sha256(normalized).hexdigest(), refs]


if __name__ == '__main__':
    image = Image(TARGET.read_bytes())
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    with Path('work/eight-refs.jsonl').open('w') as out:
        print(json.dumps([SHA, capstone.__version__], sort_keys=True), file=out)
        for start, end in load_fdes(image.data):
            print(json.dumps(scan(image, start, end, decoder), separators=(',', ':'), sort_keys=True), file=out)
