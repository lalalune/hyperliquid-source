"""Replay the parent's #115 synthetic two-account case, including both DIV widths."""
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import settlement as s
import verify as v

img = v.elf.load_image(expected=v.TARGET)
proof = v.evidence(img)
print('RE-010', v.TARGET)
for row in proof['fdes']:
    if row['start'] in ('0x44770f0', '0x4203d00', '0x4206f70', '0x44831a0'):
        print(row)
for row in proof['calls']:
    if row['at'] in ('0x44776fd', '0x4203fdc', '0x4204018', '0x44831b8'):
        print(row)

step = s.x.Machine.step
secondary = s.BASE + 0x400
row = secondary + 0x100


def run(value, patches=None):
    trace = []
    def observe(cpu, ins):
        m = cpu.memory
        if ins.va == 0x3914040:
            m.write(row + 8, 8, value)
        if ins.va in (0x4206f70, 0x44831a0, 0x4483387, 0x44832dc, 0x44832ef,
                      0x44833fd, 0x44833d6):
            trace.append((hex(ins.va), m.read(row + 0x30, 4)))
        return step(cpu, ins)

    with patch.object(s.x.Machine, 'step', observe):
        stream = s.interpret(img, patches, stale={})
        try:
            next(stream, None)
        except s.x.Halt as exc:
            if str(exc) != 'division by zero at 0x44833d6':
                raise
        finally:
            print('side', value, 'VA/secondary leverage', trace)
    return trace


for value in (1234, 2**32-1, 2**32, 2**63):
    div = '0x44833fd' if value < 2**32 else '0x44833d6'
    trace = run(value)
    assert trace[:2] == [('0x4206f70', 7), ('0x44831a0', 7)]
    assert trace[-1] == (div, 0)
stale = {}
assert next(s.interpret(img, stale=stale), None) is None
print(stale)
assert stale == dict(fault='division by zero at 0x44833fd', before=7, after=0,
                     aggregate=1000, cross=76, isolated=124)
assert img.blob[img.offset(0x4204004)] == 0x74
try:
    run(1234, {0x4204004: 0x75})
except ValueError as exc:
    assert str(exc) == 'leverage branch'
    print('inverted zero guard detected:', exc)
else:
    raise AssertionError('missed guard corruption')
