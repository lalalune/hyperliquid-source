"""Trace #115 successful volume initialization, then compare resolved map folds."""
import contextlib
import io
from pathlib import Path
import runpy
import struct
import subprocess

assert __debug__
root = Path(__file__).resolve().parent.parent
ctor = runpy.run_path(str(root/'initialized-records/replay.py'))
with contextlib.redirect_stdout(io.StringIO()) as log:
    prior = runpy.run_path(str(root/'seeded-table-fold/replay.py'))
assert log.getvalue() == (root/'seeded-table-fold/offline.log').read_text()
print('seeded-table-fold replay matched including 250 injected-default controls')
b, rel = ctor['b'], ctor['rel']
fold = prior['fold']
decode = prior['decode']
once = decode(0x13ccad4, 0x5c87d50, 0x5c87f6c)
assert once[0x5c87e44].op_str == 'qword ptr [rax + 0x20]'
assert once[0x5c87e4a].mnemonic == 'xchg'


def rip(at):
    i = fold[at]
    return at+i.size+i.operands[-1].mem.disp


def lanes(spot, corrupt=0):
    if spot:
        guard, addr, slow = 0x561dd38, 0x561dd45, 0x561dd89
        vtable, call, select = 0x561dda6, 0x561ddc1, 0x561dd4c
        wrapper = (0xe54784, 0x3c4c590, 0x3c4c5f6)
        invoke, load, save, length = 0x3c4c5b0, 0x3c4c5b2, 0x3c4c5b7, 50
        assert fold[select].mnemonic == 'cmovne'
    else:
        guard, addr, slow = 0x561dc24, 0x561dc31, 0x561dc73
        vtable, call, select = 0x561dc9a, 0x561dca8, 0x561dc38
        wrapper = (0xec2788, 0x44db370, 0x44db3fa)
        invoke, load, save, length = 0x44db395, 0x44db3a9, 0x44db3ae, 77
        assert fold[select].mnemonic == 'cmove'
    slot = rip(addr)
    assert rip(slow) == slot and fold[guard+8].operands[0].imm == slow
    state = rip(guard)
    assert struct.unpack_from('<I', b, state-0x3000)[0] == 3
    assert rel[rip(call)] == 0x5c87d50
    entry = rip(vtable)+once[0x5c87e44].operands[0].mem.disp+corrupt
    assert rel.get(entry) == wrapper[1], 'vtable slot'
    code = decode(*wrapper)
    assert code[invoke].op_str == 'qword ptr [rbx]'
    constructor = rel[slot]
    writes = ctor['stores'](b[constructor-4096:constructor-4096+length], constructor)
    offset = code[load].operands[1].mem.disp - (0 if spot else 8)
    dest = code[save].operands[0].mem.disp
    assert code[load].operands[0].size == code[save].operands[1].size == 16
    assert [fold[select+x].operands[1].mem.disp for x in (4, 8)] == [dest, dest+8]
    pair = struct.unpack('<QQ', bytes(writes[i] for i in range(offset, offset+16)))
    print('state helper vtable-entry wrapper slot constructor src dst pair',
          *(hex(n) for n in (state, rip(call), entry, wrapper[1], slot, constructor, offset, dest)), pair)
    return pair


perp, spot = lanes(False), lanes(True)
for kind in [False, True]:
    try:
        lanes(kind, -8)
    except AssertionError as exc:
        assert str(exc) == 'vtable slot'
        print('vtable -8 rejected', kind)
    else:
        raise AssertionError('vtable corruption accepted')

cmd = 'cargo test -q --offline --locked --manifest-path src/node115-fees/Cargo.toml --test table_fold initialized_matrix -- --nocapture'
out = subprocess.check_output(cmd.split(), text=True)
rows = [x for x in out.splitlines() if x.startswith('lazy ')]
assert len(rows) == 1125
limit = 2**64-1
index = 0
for i in range(125):
    entries = []
    for layout, mode, value, bit, default in [
        (0, i%5, 10, 0, perp), (0, i//5%5, 100, 63, perp), (1, i//25, 1000, 66, spot)
    ]:
        pair = prior['resolve'](prior['layouts'][layout], mode, value, bit, None)
        entries.append(default if pair[0] is None else pair)
    for count in range(3):
        for seed in (0, limit-1112, limit):
            sums = [0, 0]
            carries = 0
            for pair in entries[:count]+[entries[-1], (seed, 0)]:
                for k in range(2):
                    wide = sums[k]+pair[k]
                    carries += wide > limit
                    sums[k] = min(wide, limit)
            assert rows[index] == f'lazy {i} {count} {seed} {sums[0]} {carries}', rows[index]
            print(rows[index])
            index += 1
print('matched', index, '/', len(rows))
