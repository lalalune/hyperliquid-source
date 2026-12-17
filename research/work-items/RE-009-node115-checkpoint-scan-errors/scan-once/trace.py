"""Decode the scanner's three guarded Once edges, including warm continuations."""
import sys
from pathlib import Path
import capstone as cs

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from verify_scan import SCAN, SHA256, CALLERS, at, load_image, verify_target, require

im = load_image()
print("RE-009 #115", SHA256, cs.__version__, verify_target(im)[hex(SCAN)])
print("callers", *(hex(site) for site in CALLERS))
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
body = at(im, SCAN, im.exact_fde(SCAN)[1] - SCAN)
edges = [
    (0x4469394, 0x44693da, 0x4469415, 0x446939e),
    (0x446939e, 0x446941d, 0x4469458, 0x44693b0),
    (0x4469473, 0x44698bb, 0x44698f6, 0x4469481),
]

def rip(i):
    return i.address + i.size + i.disp

def check(start, cold, call, resume, raw):
    hot = list(decoder.disasm(raw, start))
    require(hot[0].mnemonic == 'mov' and rip(hot[0]) == 0x64f01d8, "Once read")
    require(hot[1].op_str == "eax, eax" and hot[1].mnemonic == 'test', "state")
    require(hot[-1].mnemonic == 'jne' and hot[-1].operands[0].imm == cold, "cold")
    slow = list(decoder.disasm(at(im, cold, call+6-cold), cold))
    require([rip(i) for i in slow if i.disp_size == 4 and 'rip' in i.op_str] ==
            [0x64f01c0, 0x64f01d8, 0x63fe250, 0x63fe278, 0x64df9f0], "Once operands")
    require(slow[-1].address == call and slow[-1].mnemonic == 'call', "dispatch")
    jump = next(decoder.disasm(at(im, call+6, 5), call+6))
    require(jump.mnemonic == "jmp" and jump.operands[0].imm == resume, "resume")
    return hot + slow + [jump]

for edge in edges:
    start, _, _, resume = edge
    raw = body[start-SCAN:resume-SCAN]
    for i in check(*edge, raw):
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
    for off in (2, len(raw)-1):
        bad = bytearray(raw)
        bad[off] ^= 1
        try:
            check(*edge, bad)
        except (ValueError, AssertionError, RuntimeError, SystemExit) as err:
            print("rejected", hex(start+off), err)
        else:
            raise AssertionError("accepted mutation")
