"""Static comparison of tag 56 dispatch and the two dependent calls."""
import hashlib
from pathlib import Path
import struct
import subprocess
import sys

import capstone

HERE = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
NODE = 'artifacts/node/115/hl-node'
TABLE = 0x922128
LEAF = 0x5436860
RANGES = [(0x53785b0, 0x53785c6), (0x53786af, 0x53786d7),
          (0x5378767, 0x53787aa), (0x5379190, 0x53791da),
          (0x5379d53, 0x5379d6a), (LEAF, LEAF + 86)]


def check(ok):
    if not ok:
        raise ValueError('comparison failed')


def extract(data):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    lines = []
    table = data[TABLE:TABLE + 113*4]
    hits = [i for i, d in enumerate(struct.unpack('<113i', table))
            if TABLE + d == 0x5379190]
    check(hits == [36])
    lines.append(f'{TABLE:x} slot 36 {table[144:148].hex()} matches {hits}')
    for start, end in RANGES:
        body = data[start-4096:end-4096]
        pc = start
        for ins in decoder.disasm(body, start):
            check(ins.address == pc)
            lines.append(f'{pc:x} {ins.bytes.hex()} {ins.mnemonic} {ins.op_str}'.rstrip())
            pc += ins.size
        check(pc == end)
    return '\n'.join(lines) + '\n'


def main():
    data = bytearray(Path(NODE).read_bytes())
    check(hashlib.sha256(data).hexdigest() == SHA)
    print('RE-010 #3914 node115', SHA, 'capstone', capstone.__version__, flush=True)
    frames = subprocess.check_output(['readelf', '-wf', NODE], text=True)
    for a, b in [(0x5378220, 0x537aa59), (LEAF, LEAF+86)]:
        (row,) = [s for s in frames.splitlines() if f' FDE ' in s and
                  f'pc={a:016x}..{b:016x}' in s]
        print(row, flush=True)
    result = extract(data)
    if sys.argv[1:] == ['--dump']:
        print(result, end='', flush=True)
        return
    expected = (HERE / 'target.txt').read_text()
    check(result == expected)
    print('exact target slices and unique slot PASS', flush=True)
    for pos in [TABLE+144, 0x5379193-4096, 0x53791b2-4096,
                0x53791cf-4096, 0x5379d56-4096, LEAF+0x46-4096]:
        data[pos] ^= 1
        try:
            check(extract(data) == expected)
        except ValueError:
            print(f'rejected file offset {pos:#x} xor 1', flush=True)
        else:
            raise ValueError('missed mutation')
        data[pos] ^= 1


if __name__ == '__main__':
    main()
