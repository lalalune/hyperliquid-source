#!/usr/bin/env python3
"""Count the #115 call sites of a function (argv[1], hex): direct rel32 calls and indirect calls through GOT slots that hold it."""
import os, struct, subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
NODE = os.path.join(HERE, "..", "..", "..", "artifacts", "node", "115", "hl-node")
TARGET = int(__import__("sys").argv[1],16)


def section(name):
    for line in subprocess.check_output(['readelf', '-SW', NODE], text=True).splitlines():
        f = line.replace('[', ' ').replace(']', ' ').split()
        if len(f) > 6 and f[1] == name:
            return int(f[3], 16), int(f[4], 16), int(f[5], 16)


def main():
    slots = []
    for line in subprocess.check_output(['readelf', '-rW', NODE], text=True).splitlines():
        f = line.split()
        if len(f) == 4 and f[2] == 'R_X86_64_RELATIVE' and int(f[3], 16) == TARGET:
            slots.append(int(f[0], 16))
    addr, off, size = section('.text')
    with open(NODE, 'rb') as fh:
        fh.seek(off)
        text = fh.read(size)
    direct, indirect = [], []
    for i in range(len(text) - 6):
        if text[i] == 0xe8 and addr + i + 5 + struct.unpack_from('<i', text, i + 1)[0] == TARGET:
            direct.append(addr + i)
        if text[i] == 0xff and text[i + 1] == 0x15 and addr + i + 6 + struct.unpack_from('<i', text, i + 2)[0] in slots:
            indirect.append(addr + i)
    print('GOT slots holding 0x%x: %s' % (TARGET, ' '.join(hex(s) for s in slots)))
    print('direct calls: %d' % len(direct))
    print('indirect calls through those slots: %d' % len(indirect))
    print(' '.join(hex(a) for a in indirect))


if __name__ == '__main__':
    main()
