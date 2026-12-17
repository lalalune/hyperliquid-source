"""Reuse the occupied protected-size setup, varying the secondary row."""
from pathlib import Path

parent = Path(__file__).resolve().parents[1] / 'protected-size' / 'probe.py'
exec(parent.read_text().split('scope = dict(')[0])

vectors = [(mode, lev, 3, 5, old, aggregate)
           for mode, lev in ((0, 0), (1, 19), (1, 20), (1, 21))
           for old in (0, 7, 20, 41)
           for aggregate in (10, 1000)]

def fixtures():
    for mode, _, size, total, _, _ in vectors:
        yield [0], [1], [total], [(100, [(0, mode, 120, size, 2, 3, 4)])]

edit('mode, leverage, size, total = vectors', 'mode, leverage, size, total, old, agg = vectors')
edit('put(secondary+0x48,1000)', 'put(secondary+0x48,agg)')
edit('1234,1234,0,0,1,7,0,0', '1234,1234,0,0,1,old,0,0')
edit('except ArithmeticError as exc:', '''except x.Halt as exc:
            if str(exc) != "division by zero at 0x44832ea":
                raise
            assert notified == [0]
            fault=1
        except ArithmeticError as exc:''')

scope = dict(vars(s), examples=fixtures, vectors=vectors)
exec(source, scope)
run = scope['interpret']
ref = list(run(img))
for i, o in ref:
    print('input', i)
    print('target', o)
for at, old, new in [(0x4201cc2,0x74,0x75),(0x4483407,0x29,0x01),
                     (0x4483413,0x01,0x29)]:
    assert img.blob[img.offset(at)] == old
    mismatch = next(i for i,r in enumerate(run(img,{at:new})) if r != ref[i])
    print('detected',hex(at),old,new,mismatch)
