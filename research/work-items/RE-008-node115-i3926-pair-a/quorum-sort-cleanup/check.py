# SPDX-License-Identifier: MIT
"""Trace quorum scratch storage and cleanup in the twelve-unit base archive."""
import contextlib
import io
from pathlib import Path
import runpy
import struct
import subprocess

p = Path(__file__).parent.parent / 'quorum-drift-cycle'
with contextlib.redirect_stdout(io.StringIO()) as log:
    old = runpy.run_path(str(p / 'check.py'))
assert log.getvalue() == (p / 'trace.log').read_text(encoding="utf-8")
wide, g, read, refs = (old[k] for k in ('wide', 'g', 'read', 'refs'))
ctx = wide['ctx']
print('RE-008 #3926 Linux x86-64', ctx['digest'])
archives = [g['w'] / run / 'twelve/libvote.a' for run in 'ab']
wide['objects'].clear()
lists = [[n for n in subprocess.check_output(['ar', 't', ar], text=True).splitlines()
          if n.startswith(('libvote.libbase.base.', 'libvote.vote_quorum_probe.'))] for ar in archives]
assert lists[0] == lists[1] and len(lists[0]) == 18
for member in lists[0]:
    a, b = [subprocess.check_output(['ar', 'p', ar, member]) for ar in archives]
    assert a == b
    print('both', member, g['sha'](a))
    wide['objects'].append(wide['ELFFile'](io.BytesIO(a)))

name = old['indirect'](g['projection'], 0x652, 'driftsort_main')
obj, sec = wide['resolve'](name)
base = 0x4f3cef0
f, target = wide['frame'](base, 326)
assert wide['edge']((obj, sec), 0xc1, 'drift4sort') == old['drift_name']
drift = wide['resolve'](old['drift_name'])
assert drift[1].data() == old['drift'][1].data()
assert list(refs(drift[0], drift[1].name)) == list(refs(old['drift'][0], old['drift'][1].name))
bindings = [
    (0x75, 9, 'handle_error', 0x64df498),
    (0x8c, 9, '_rjem_malloc', 0x64df480),
    (0xc1, 4, old['drift_name'], 0x4f67a40),
    (0xe8, 9, '_rjem_sdallocx', 0x64df4a0),
    (0x108, 9, 'handle_error', 0x64df498),
    (0x127, 4, '_Unwind_Resume', 0x63f0a50),
    (0x13a, 9, '_rjem_sdallocx', 0x64df4a0),
    (0x142, 4, '_Unwind_Resume', 0x63f0a50),
]
raw = sec.data()
assert len(raw) == 326
out = bytearray(raw)
for (off, k, n, a), (i, kind, role, dst) in zip(refs(obj, sec.name), bindings, strict=True):
    assert (off, k, a) == (i, kind, -4) and role in n
    print('field', hex(base+off), k, n, a, hex(dst))
    struct.pack_into('<i', out, off, dst+a-base-off)
body = read(base, 326)
print('raw', sum(x == y for x, y in zip(raw, body)), raw.hex())
print('placed', g['sha'](out), out.hex())
assert out == body

def reject(data, expected):
    assert data == expected
    for i in range(len(data)):
        changed = bytearray(data)
        changed[i] ^= 1
        assert changed != expected
    print('rejected', len(data), 'one-byte flips')

reject(out, body)
dynamic = {0x64df498: (8, '', 0x141e264), 0x64df480: (8, '', 0x6355830),
           0x64df4a0: (8, '', 0x635de30), 0x64ee178: (7, '_Unwind_Resume', 0)}
elf = wide["elf"]
dyn=elf.get_section_by_name('.dynsym')
for section in ('.rela.dyn','.rela.plt'):
    for r in elf.get_section_by_name(section).iter_relocations():
        addr=r['r_offset']
        if addr in dynamic:
            actual=r['r_info_type'],dyn.get_symbol(r['r_info_sym']).name,r['r_addend']
            assert actual==dynamic.pop(addr)
            print(section,hex(addr),actual,struct.pack('<QQq',addr,r['r_info'],r['r_addend']).hex())
assert not dynamic
assert read(0x63f0a50,6)==b'\xff\x25'+struct.pack('<i',0x64ee178-0x63f0a56)

frames=obj.get_section_by_name('.eh_frame').data()
rels=list(refs(obj,'.eh_frame'))
(pos,)=[i-8 for i,k,n,a in rels if (k,n,a)==(2,sec.name,0)]
start=pos+4-ctx['u32'](frames,pos+4)
cie=ctx['cleanup']
table_name=sec.name.replace('.text.','.gcc_except_table.')
lsda=0x38539c
table=obj.get_section_by_name(table_name).data()
assert len(table)==24 and table==read(lsda,len(table))
assert list(refs(obj,'.data.DW.ref.rust_eh_personality'))==[(0,1,'rust_eh_personality',0)]
for p,va,fields in [(start,cie,[(19,'DW.ref.rust_eh_personality',ctx['slot'])]),
                    (pos,f,[(8,sec.name,base),(17,table_name,lsda)])]:
    src=frames[p:p+4+ctx['u32'](frames,p)]
    assert [r for r in rels if p<=r[0]<p+len(src)]==[(p+i,2,n,0) for i,n,_ in fields]
    linked=bytearray(src)
    if p==pos:
        struct.pack_into('<I',linked,4,f+4-cie)
    for i,_,dest in fields:
        struct.pack_into('<i',linked,i,dest-va-i)
    assert linked==read(va,len(src))
    print('frame',hex(va),src.hex(),linked.hex())
    if p==pos:
        assert linked==target
print('LSDA',hex(lsda),table.hex())
reject(linked, target)
reject(table, read(lsda, 24))
projection = wide['resolve'](wide['names'][0])
assert old['indirect'](projection, 0x652, 'driftsort_main') == name
print('caller', projection[1].data()[0x640:0x660].hex())

# Omitted LPStart and type table. Each call-site field is ULEB128.
def rows(data):
    assert data[:4] == bytes.fromhex('ffff0111') and data[21:] == bytes(3)
    values = []
    v = shift = 0
    for b in data[4:21]:
        v |= (b & 127) << shift
        if b < 128:
            values.append(v)
            v = shift = 0
        else:
            shift += 7
    assert not shift and len(values) == 12
    return [tuple(values[i:i+4]) for i in range(0, 12, 4)]

sites = rows(table)
print('sites', sites)
assert sites == [(0, 183, 0, 0), (183, 14, 268, 0), (197, 129, 0, 0)]
for off, kind, role, dst in bindings:
    pc = off + 4
    (pad,) = [landing for start, size, landing, action in sites if start <= pc-1 < start+size]
    assert pad == (268 if off == 0xc1 else 0)
    print('return', hex(base+pc), role, 'cleanup', hex(base+pad) if pad else 'none')
for index in (12, 14):
    wrong = bytearray(table)
    wrong[index] ^= 1
    assert rows(wrong) != sites
    print('changed dispatch', rows(wrong))

# Preserve the comparator stack displacement difference at the caller.
at = 0x22be3ea
caller = bytearray(projection[1].data()[0x645:0x656])
struct.pack_into('<i', caller, 13, 0x64e4df8-at-17)
actual = read(at, 17)
assert [(i, a, b) for i, (a, b) in enumerate(zip(caller, actual)) if a != b] == [(4, 15, 7)]
print('caller context', hex(at), caller.hex(), actual.hex())
