"""Static comparison of the two payload release decisions, without node execution."""
import contextlib
import io
import itertools
import runpy
from pathlib import Path

packet = Path(__file__).parent
with contextlib.redirect_stdout(io.StringIO()):
    nav = runpy.run_path(str(packet.parent / 'tree-navigation/replay.py'))
decoder = nav['decoder']
image = nav['image']
print('RE-010 #115 Linux x86-64', nav['base']['digest'])
assert nav['edges'][1] == (122, 9, -4, 'sdallocx')
print('object', nav['drop'], nav['edges'])
high = 1 << 63


def describe(buf, start, linked):
    """Match every instruction from the non-null item path to the backedge."""
    rows = {i.address-start: i for i in decoder.disasm(buf, start)}
    if linked:
        first, repeat, base, shift, byte, index, alloc = 245, 224, 'r13', 'rbp', 'bpl', 24, 'r12'
        assert rows[188].op_str == 'r15, 0x8000000000000000' and rows[188].mnemonic == 'movabs'
        load = rows[208]
        assert load.mnemonic == 'mov' and load.op_str.startswith('r12, qword ptr [rip + ')
        assert load.address + load.size + load.disp == nav['alloc']
    else:
        first, repeat, base, shift, byte, index, alloc = 164, 144, 'r12', 'r13', 'r13b', 16, 'r15'
        assert rows[119].mnemonic == 'mov' and rows[119].op_str == 'r15, qword ptr [rip]'
    cursor = first

    def take(expected):
        nonlocal cursor
        row = rows[cursor]
        assert row.mnemonic + ' ' + row.op_str == expected, (row.address, expected)
        cursor += row.size

    take(f'imul rcx, qword ptr [rsp + {index:#x}], 0xd8')
    take('lea rdx, [rax + rcx]')
    take(f'lea {base}, [rax + rcx]')
    take(f'add {base}, 0x60')
    take('xor ebp, ebp' if linked else 'xor r13d, r13d')
    take('cmp dword ptr [rax + rcx + 0x60], 2')
    take(f'sete {byte}')
    take('shl ebp, 3' if linked else 'shl r13d, 3')
    take(f'mov rsi, qword ptr [{shift} + rdx + 0x90]')
    take('test rsi, rsi')
    next_field = 307 if linked else 228
    take(f'je {start+next_field:#x}')

    def release(offset, bits):
        take(f'mov rdi, qword ptr [{base} + {shift} + {offset:#x}]')
        take(f'shl rsi, {bits}')
        take('xor edx, edx')
        take(f'call {alloc}')

    release(56, 3)
    assert cursor == next_field
    take(f'mov rsi, qword ptr [{base} + {shift} + 0x58]')
    if linked:
        take('cmp rsi, r15')
        take(f'je {start+repeat:#x}')
    take('test rsi, rsi')
    cond = rows[cursor].mnemonic
    take(('je' if linked else 'jle') + f' {start+repeat:#x}')
    release(96, 5)
    take(f'jmp {start+repeat:#x}')
    assert cursor == (338 if linked else 254)
    return cond


def verify(buf, start):
    linked = bool(start)
    end = len(buf)
    print('body', hex(start), hex(start+end), nav['base']['sha'](buf), buf.hex())
    first = 245 if linked else 164
    last = 338 if linked else 254
    rows = list(decoder.disasm(buf, start))
    assert rows[-1].address + rows[-1].size == start+end
    condition = describe(buf, start, linked)
    controls = []
    for row in rows:
        p = row.address-start
        if first <= p < last or p in ((188, 208) if linked else (119,)):
            print(hex(row.address), row.bytes.hex(), row.mnemonic, row.op_str)
            changed = bytearray(buf)
            changed[p+row.size-1] ^= 1
            try:
                describe(changed, start, linked)
            except (AssertionError, KeyError):
                controls.append(p)
            else:
                raise AssertionError(p)
    print('rejected instruction mutations', len(controls), controls)
    return condition


source = verify(nav['outer'], 0)
targets = [verify(image.get(start, nav['ends'][start]-start), start)
           for start in (0x242dfc0, 0x242e150)]


def calls(condition, tag, words, blocks):
    # Relative pointer-field offsets within one payload, size, flags.
    shift = 8 if tag == 2 else 0
    result = []
    if words:
        result.append((56+shift, words*8, 0))
    if condition == 'je':
        active = blocks not in (0, high)
    else:
        assert condition == 'jle'
        active = 0 < blocks < high
    if active:
        result.append((96+shift, blocks*32, 0))
    return result


for cond in targets:
    count = 0
    for case in itertools.product([0, 1, 2], [0, 1, 2, (high-1)//8],
                                  [high, 0, 1, 2, (high-1)//32]):
        expected = calls(cond, *case)
        assert calls(source, *case) == expected
        if not count or case[1] == 1:
            print(case, expected)
        count += 1
    print('matched valid cases', count)
    # Compare only the branch, never construct an invalid Rust allocation.
    bad = (2, 0, high+1)
    assert bool(calls(cond, *bad)) and not calls(source, *bad)
    print('outside model: high+1 passes target guard only')

observations = (packet/'observed.txt').read_text().splitlines()
cases = list(itertools.product(range(3), [0, 1, 2, 4, 13], [high, 0, 1, 2, 9]))
for line, case in zip(observations, cases, strict=True):
    fields = line.split()
    assert tuple(map(int, fields[:3])) == case
    for cond in targets:
        predicted = []
        for offset, size, flags in calls(cond, *case):
            predicted.extend(['words' if offset in (56,64) else 'blocks', str(size)])
        assert fields[3:] == predicted
print('Rust release identities and sizes agree for', len(cases), 'trees against both copies')
