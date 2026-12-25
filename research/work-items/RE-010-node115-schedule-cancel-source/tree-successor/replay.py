"""MIT. Pair reachable successor instructions by control flow, including failure edges."""
import contextlib
import io
from pathlib import Path
import runpy
import struct

with contextlib.redirect_stdout(io.StringIO()):
    first = runpy.run_path(str(Path(__file__).resolve().parents[1]/'tree-first-item/replay.py'))
nav, va, raw, target = (first[k] for k in ('nav','va','raw','target'))
placed = bytes(nav['placed'])
print('RE-010 #115',nav['base']['digest'],nav['name'],hex(va),hex(nav['ends'][va]))
for buf in (raw,placed,target):
    print(nav['base']['sha'](buf),buf.hex())

# Use low VA digits for both layouts as in tree-first-item.
base = va-0x6e0
starts = [(0x897,0x8c4),(0x7d6,0x73f),(0xa7b,0xa7b)]
stops = {(0x8f8,0x928),(0x951,0x981)}
bindings = {454:(499,nav['alloc']),904:(904,nav['alloc']),
            911:(911,nav['first']),917:(917,nav['fail']),
            926:(926,nav['second']),932:(932,nav['fail'])}


def walk(left, right, emit=False):
    a,b = [{i.address-base:i for i in nav['decoder'].disasm(data,va)}
           for data in (left,right)]
    seen = {}
    pending = starts.copy()
    exits = set()
    refs = {}
    while pending:
        x,y = pending.pop()
        if (x,y) in stops:
            exits.add((x,y))
            continue
        if x in seen:
            assert seen[x] == y
            continue
        assert y not in seen.values()
        seen[x] = y
        i,j = a[x],b[y]
        if emit:
            print(*(f'{k.address:#x} {k.bytes.hex()} {k.mnemonic} {k.op_str}'.strip() for k in (i,j)),sep=' | ')
        assert i.mnemonic == j.mnemonic
        op = i.mnemonic
        if op.startswith('j'):
            pending.append((int(i.op_str,16)-base,int(j.op_str,16)-base))
            if op == 'jmp':
                continue
        elif 'rip' in i.op_str:
            assert (i.size,i.disp_offset,i.disp_size) == (j.size,j.disp_offset,j.disp_size)
            assert i.bytes[:i.disp_offset] == j.bytes[:j.disp_offset]
            p,q = [k.address-va+k.disp_offset for k in (i,j)]
            slot = i.address+i.size+i.disp
            assert slot == j.address+j.size+j.disp
            refs[p] = (q,slot)
        elif op == 'nop':
            assert (x,y) in [(0x8aa,0x8d7),(0x7f1,0x75a),(0x90c,0x93c)]
        else:
            assert i.bytes == j.bytes
            if op == 'ud2':
                continue
        pending.append((x+i.size,y+j.size))
    assert exits == stops and refs == bindings
    return [(a[x],b[y]) for x,y in sorted(seen.items())]


pairs = walk(placed,target,True)
for side in (0,1):
    rejected = []
    for pair in pairs:
        i = pair[side]
        if i.mnemonic == 'nop':
            continue
        pos = i.address-va+i.size-1
        args = [placed,target]
        bad = bytearray(args[side])
        bad[pos] ^= 1
        args[side] = bytes(bad)
        try:
            walk(*args)
        except (AssertionError,KeyError,ValueError):
            rejected.append(pos)
            continue
        raise AssertionError(hex(i.address))
    print('rejected',side,len(rejected),rejected)

# Count every paired instruction, including padding and changed internal branches.
print('paired instructions',len(pairs))
for side in (0,1):
    print('extent sum',side,sum(pair[side].size for pair in pairs))
for mode in ('raw','function','instruction'):
    equal = 0
    different = []
    for i,j in pairs:
        p = i.address-va
        data = bytearray(raw[p:p+i.size]) if mode != 'function' else i.bytes
        if mode == 'instruction' and 'rip' in i.op_str:
            field = p+i.disp_offset
            _,kind,addend,_ = next(r for r in nav['refs'] if r[0] == field)
            assert kind in (2,9) and addend == -4
            struct.pack_into('<i',data,i.disp_offset,bindings[field][1]+addend-j.address-i.disp_offset)
        if data == j.bytes:
            equal += j.size
        else:
            different.append((hex(i.address),hex(j.address),data.hex(),j.bytes.hex()))
    print(mode,'whole instructions equal bytes',equal,'differences',different)

# Check the full permutation using the terminal path's independently checked sites.
with contextlib.redirect_stdout(io.StringIO()):
    terminal = runpy.run_path(str(Path(__file__).resolve().parents[1]/'tree-terminal/replay.py'))
assert terminal['placed'] == placed and terminal['target'] == target
all_refs = {**bindings,394:(229,nav['alloc']),856:(298,nav['alloc'])}
assert sorted(all_refs) == [p for p,_ in nav['src']]
assert sorted(all_refs.values()) == sorted(nav['dst'])
for p,(q,slot) in sorted(all_refs.items()):
    for buf,pos in [(placed,p),(target,q)]:
        assert va+pos+4+struct.unpack_from('<i',buf,pos)[0] == slot
    print('field',p,q,hex(slot))
for p,q in [(454,298),(856,499)]:
    assert all_refs[p] != (q,nav['alloc'])
    assert va+q+4+struct.unpack_from('<i',target,q)[0] == nav['alloc']
    print('same slot but wrong path',p,q)
