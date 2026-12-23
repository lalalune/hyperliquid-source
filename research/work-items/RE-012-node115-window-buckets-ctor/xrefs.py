#!/usr/bin/env python3
"""Static cross references of 0x420fe10 in #115: the RELATIVE relocation that fills its GOT slot
and the call [rip+disp] sites that use that slot. Usage, from the repository root: python3 xrefs.py"""
import hashlib
import struct

NODE = "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FUNC = 0x420fe10
TEXT_VA, TEXT_OFF, TEXT_SIZE = 0x1419300, 0x1418300, 0x4fd88a0
RELA_OFF, RELA_SIZE = 0x6be8, 0x163cc8

data = open(NODE, "rb").read()
assert hashlib.sha256(data).hexdigest() == SHA, "wrong target"
slots = []
for at in range(RELA_OFF, RELA_OFF + RELA_SIZE, 24):
    offset, info, addend = struct.unpack_from("<QQq", data, at)
    if info == 8 and addend == FUNC:
        slots.append(offset)
        print("R_X86_64_RELATIVE slot 0x%x -> 0x%x" % (offset, addend))
text = data[TEXT_OFF:TEXT_OFF + TEXT_SIZE]
direct = 0
at = text.find(b"\xff\x15")
while at >= 0:
    va = TEXT_VA + at
    target = va + 6 + struct.unpack_from("<i", text, at + 2)[0]
    if target in slots:
        print("call [rip] at 0x%x via slot 0x%x" % (va, target))
    at = text.find(b"\xff\x15", at + 1)
for at in range(len(text) - 5):
    if text[at] in (0xe8, 0xe9) and TEXT_VA + at + 5 + struct.unpack_from("<i", text, at + 1)[0] == FUNC:
        direct += 1
print("direct call/jmp rel32 sites: %d" % direct)
