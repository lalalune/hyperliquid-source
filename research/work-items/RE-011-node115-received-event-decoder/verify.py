#!/usr/bin/env python3
"""Localize node 115 Received(address,uint256) log decoder 0x3897560; record nearest rebuilds."""
import argparse
import difflib
import glob
import hashlib
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

TARGET = ROOT / 'artifacts/node/115/hl-node'
TARGET_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x3897560, 0x389775e
CALLER, CALLER_END, CALL_SITE = 0x42100c0, 0x42106a0, 0x4210124
ERROR_DROP = 0x38f9750
SIGNATURE = b'Received(address,uint256)'
EMITTER = bytes.fromhex('22' * 20)
MASK = (1 << 64) - 1
RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B,
      0x0000000080000001, 0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088,
      0x0000000080008009, 0x000000008000000A, 0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
      0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
      0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]


def keccak256(data):
    """Plain Keccak-256 (Ethereum padding 0x01)."""
    rate = 136
    msg = bytearray(data) + b'\x01'
    msg += b'\x00' * (-len(msg) % rate)
    msg[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for at in range(0, len(msg), rate):
        for i in range(rate // 8):
            a[i % 5][i // 5] ^= struct.unpack_from('<Q', msg, at + 8 * i)[0]
        for rc in RC:
            c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
            d = [c[(x - 1) % 5] ^ (((c[(x + 1) % 5] << 1) | (c[(x + 1) % 5] >> 63)) & MASK) for x in range(5)]
            a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
            b = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    r = ROT[x][y]
                    b[y][(2 * x + 3 * y) % 5] = ((a[x][y] << r) | (a[x][y] >> (64 - r))) & MASK if r else a[x][y]
            a = [[b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
            a[0][0] ^= rc
    return b''.join(struct.pack('<Q', a[i % 5][i // 5]) for i in range(4))


def require(ok, message):
    if not ok:
        raise ValueError(message)


class Image:
    def __init__(self, data):
        require(hashlib.sha256(data).hexdigest() == TARGET_SHA, 'Target digest differs')
        self.data, self.sections = data, sections(data)

    def read(self, va, size):
        for s in self.sections:
            if s['address'] and s['address'] <= va and va + size <= s['address'] + s['size']:
                at = s['offset'] + va - s['address']
                return self.data[at:at + size]
        raise ValueError(f'Unmapped {va:#x}')


def rip(image, va, length, disp_at):
    """Resolve a RIP-relative operand: instruction at va of length bytes, disp32 at offset disp_at."""
    return va + length + struct.unpack('<i', image.read(va + disp_at, 4))[0]


def facts(image):
    """Binary facts about the decoder and its caller; every value is read from the target."""
    _, rows = eh_frame_records(image.data, image.sections)
    require([r['end'] for r in rows if r['start'] == START] == [END], 'Decoder is not one complete FDE')
    require([r['end'] for r in rows if r['start'] == CALLER] == [CALLER_END], 'Caller is not one complete FDE')
    sig = keccak256(SIGNATURE)
    require(keccak256(b'') == bytes.fromhex('c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470'),
            'keccak self-test failed')
    # Topic-0 compare: pcmpeqb xmm1,[rip] at 0x38975b5 (high half), xmm0,[rip] at 0x38975bd (low half).
    hi, lo = rip(image, 0x38975b5, 8, 4), rip(image, 0x38975bd, 8, 4)
    require(image.read(lo, 16) + image.read(hi, 16) == sig, 'Topic-0 constant is not keccak256(signature)')
    # Error::InvalidEventSignatureHash expected = 0x457880 (two 16-byte loads) and name = signature text.
    e0 = rip(image, 0x389772b, 7, 3)
    require(image.read(e0, 32) == sig, 'Expected-hash constant differs')
    name = rip(image, 0x3897746, 7, 3)
    require(image.read(0x3897751, 4) == bytes.fromhex('48c74750'), 'Name length store differs')
    require(image.read(name, struct.unpack('<I', image.read(0x3897755, 4))[0]) == SIGNATURE, 'Event name differs')
    mism = rip(image, 0x3897629, 7, 3)
    require(image.read(mism, struct.unpack('<I', image.read(0x3897638, 4))[0]) == b'topic list length mismatch',
            'Length-mismatch text differs')
    # Result tags written by the decoder: 0x0b Other, 0x07 InvalidEventSignatureHash, 0x01 Overrun, 0x0c Ok.
    tags = {0x3897618: (b'\xc6\x07', 0xb), 0x3897743: (b'\xc6\x07', 0x7), 0x389760a: (b'\xc6\x03', 0x1),
            0x38976c7: (b'\xc6\x03', 0xc)}
    for va, (op, tag) in tags.items():
        require(image.read(va, 3) == op + bytes([tag]), f'Tag store at {va:#x} differs')
    calls = []
    body = image.read(START, END - START)
    for at in range(len(body) - 4):
        if body[at] == 0xe8 and START + at + 5 + struct.unpack_from('<i', body, at + 1)[0] == ERROR_DROP:
            calls.append(START + at)
    require(calls == [0x38975ee, 0x389765c], f'Error drop calls are {calls}')
    require(image.read(CALL_SITE, 1) == b'\xe8' and
            CALL_SITE + 5 + struct.unpack('<i', image.read(CALL_SITE + 1, 4))[0] == START, 'Caller call differs')
    lo16, hi4 = rip(image, 0x42100ec, 8, 4), rip(image, 0x42100e4, 8, 4)
    require(image.read(lo16, 16) + image.read(hi4, 4) == EMITTER, 'Caller emitter filter differs')
    return {'signature': SIGNATURE.decode(), 'topic0': '0x' + sig.hex(), 'error_drop_calls': [hex(c) for c in calls],
            'emitter': '0x' + EMITTER.hex(), 'caller': hex(CALLER)}


def norm(text):
    out = []
    for line in text.splitlines():
        m = re.match(r'\s*[0-9a-f]+:\s+(.*)', line)
        if not m:
            continue
        ins = re.sub(r'<[^>]*>|#.*', '', m.group(1))
        ins = re.sub(r'\[rip\+0x[0-9a-f]+\]', '[rip+X]', ins)
        ins = re.sub(r'^(j[a-z]+|call)\s+[0-9a-f]+\s*$', r'\1 X', ins.strip())
        out.append(re.sub(r'\s+', ' ', ins.strip()))
    return out


def rebuild(image):
    """Build the probe harness and compare each decoder candidate to the target (negative result expected)."""
    target = norm(subprocess.run(['objdump', '-d', '-Mintel', '--no-show-raw-insn', f'--start-address={START}',
                                  f'--stop-address={END}', str(TARGET)], check=True, capture_output=True,
                                 text=True).stdout)
    rows = []
    with tempfile.TemporaryDirectory(prefix='received-probe-') as tmp:
        env = dict(os.environ, RUSTFLAGS='-C save-temps', CARGO_TARGET_DIR=tmp)
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--locked', '--quiet', '--manifest-path',
                        str(PACKET / 'harness/Cargo.toml')], check=True, env=env)
        objs = sorted(glob.glob(tmp + '/release/deps/received_event_probe-*.o') +
                      glob.glob(tmp + '/release/deps/events-*.o'))
        for obj in objs:
            for line in subprocess.run(['nm', '-S', obj], capture_output=True, text=True, check=True).stdout.splitlines():
                p = line.split()
                if len(p) == 4 and p[2] in 'tT' and ('decode_raw_log' in p[3] or 'rcv_slice' in p[3]):
                    text = subprocess.run(['objdump', '-d', '-Mintel', '--no-show-raw-insn', '-j', '.text.' + p[3],
                                           obj], capture_output=True, text=True, check=True).stdout
                    got = norm(text)
                    same = sum(b.size for b in difflib.SequenceMatcher(None, target, got, autojunk=False).get_matching_blocks())
                    rows.append((re.sub(r'17h[0-9a-f]{16}E', 'E', p[3]), int(p[1], 16), len(got), same))
    require(rows, 'No candidate decoder was built')
    for name, size, count, same in sorted(rows):
        print(f'CANDIDATE {name}: {size} bytes, {count} insns, {same}/{len(target)} target insns in aligned equal runs '
              f'(target {END - START} bytes)')
    require(all(size != END - START for _, size, _, _ in rows), 'A candidate now has the target size: re-review')
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--rebuild', action='store_true', help='also build the probe harness and report the gap')
    args = ap.parse_args()
    image = Image(TARGET.read_bytes())
    f = facts(image)
    for k, val in f.items():
        print(f'FACT {k}: {val}')
    print(f'PASS decoder {START:#x}..{END:#x} ({END - START} bytes) localized; not byte-matched')
    if args.rebuild:
        rebuild(image)


if __name__ == '__main__':
    main()
