#!/usr/bin/env python3
"""MIT. Offline, fail-closed static audit of one #115 retired copy pair."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import capstone
from capstone import x86

if not __debug__:
    raise SystemExit('Assertions are required; do not use -O')
sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
INPUT = json.loads((HERE / 'inputs.json').read_text())
sha = lambda b: hashlib.sha256(b).hexdigest()
for path, digest in INPUT['tools'].items():
    if not (sha((ROOT / path).read_bytes()) == digest):
        raise AssertionError(path)
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import fde_extents
raw = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
if not (sha(raw) == INPUT['target_sha256']):
    raise AssertionError()
secs = sections(raw)
frames = {f['start']: f['end'] for f in fde_extents(raw)[1] if f['section'] == '.text'}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True

def read(va, n):
    if n <= 0:
        raise ValueError('nonpositive read')
    for s in secs:
        if s['type'] != 8 and s['address'] <= va and va + n <= s['address'] + s['size']:
            o = s['offset'] + va - s['address']
            b = raw[o:o+n]
            if len(b) == n:
                return b
    raise ValueError('unmapped or cross-section read')

# There are no relocation overlays in the audited root bodies or literal slices.
relocations = []
for sec in secs:
    if sec['type'] == 4:
        if not (sec['size'] % 24 == 0):
            raise AssertionError()
        relocations += [x[0] for x in struct.iter_unpack('<QQq', read(sec['address'], sec['size']))]

def no_overlay(a, n):
    if not (not any(a - 7 <= r < a + n for r in relocations)):
        raise AssertionError()

def decode(a):
    b = read(a, frames[a] - a)
    ins = list(md.disasm(b, a))
    if not (sum(i.size for i in ins) == len(b)):
        raise AssertionError()
    return b, ins

def scan(a):
    b, ins = decode(a)
    starts = {i.address for i in ins}
    rows, local = [], []
    norm = bytearray(b)
    for i in ins:
        branch = i.group(capstone.CS_GRP_CALL) or i.group(capstone.CS_GRP_JUMP)
        if branch:
            if not (len(i.operands) == 1 and i.operands[0].type == x86.X86_OP_IMM):
                raise AssertionError('unresolved indirect flow')
            dst = i.operands[0].imm
            if a <= dst < frames[a]:
                if not (dst in starts):
                    raise AssertionError()
                local.append([i.address-a, dst-a])
            else:
                if not (i.imm_size == 4):
                    raise AssertionError()
                off = i.address-a+i.imm_offset
                rows.append([off, 'code', dst])
                norm[off:off+4] = bytes(4)
        for op in i.operands:
            if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP:
                if not (i.disp_size == 4):
                    raise AssertionError()
                off = i.address-a+i.disp_offset
                rows.append([off, 'data', i.address+i.size+op.mem.disp])
                norm[off:off+4] = bytes(4)
    return b, bytes(norm), rows, local, ins

A, B = 0x3c43780, 0x2925e40
if not (frames[A] == A+325 and frames[B] == B+325):
    raise AssertionError()
ba, na, ra, la, ia = scan(A)
bb, nb, rb, lb, ib = scan(B)
if not (ia[-1].mnemonic == ib[-1].mnemonic == "ret"):
    raise AssertionError()
if not (na == nb and ba != bb and la == lb):
    raise AssertionError()
if not ([r[:2] for r in ra] == [r[:2] for r in rb]):
    raise AssertionError()
if not (len(ra) == 10):
    raise AssertionError()
no_overlay(A, len(ba)); no_overlay(B, len(bb))
# (LEA offset, length-MOV offset, call offset, pointer register, length register, length)
flows = [(0x7c,0x83,0x8b,'rsi','edx',6), (0x96,0xa2,0xad,'rdx','ecx',7),
         (0xc5,0xcc,0xd4,'rsi','edx',11), (0xe3,0xef,0xfa,'rdx','ecx',4)]
flow_by_field = {o+3:(o,m,c,p,l,n) for o,m,c,p,l,n in flows}
for start, instructions in [(A,ia),(B,ib)]:
    byoff = {i.address-start:i for i in instructions}
    for o,m,c,p,l,n in flows:
        lea, mov = byoff[o], byoff[m]
        if not (lea.mnemonic == 'lea' and lea.reg_name(lea.operands[0].reg) == p):
            raise AssertionError()
        if not (mov.mnemonic == 'mov' and mov.reg_name(mov.operands[0].reg) == l):
            raise AssertionError()
        if not (mov.operands[1].imm == n and byoff[c].mnemonic == 'call'):
            raise AssertionError()
        # Require the exact intervening setup, excluding the final call.
        tail = [(i.mnemonic,i.op_str) for i in instructions if m < i.address-start < c]
        if not (tail == ([('mov','rdi, r15')] if p == 'rsi' else [('mov','rsi, r15'),('mov','r8, r14')])):
            raise AssertionError()

rows=[]
for (off,kind,x),(_,_,y) in zip(ra,rb):
    row={'field':hex(off),'kind':kind,'target':hex(x),'reference':hex(y)}
    if kind == 'data':
        n=flow_by_field[off][-1]
        px,py=read(x,n),read(y,n)
        no_overlay(x,n);no_overlay(y,n)
        if not (px == py):
            raise AssertionError()
        rx,ry=read(x,64),read(y,64)
        row.update(length=n,text=px.decode('ascii'),equal=True,raw64_target=rx.hex(),raw64_reference=ry.hex(),
                   first_64_difference=next((i for i in range(64) if rx[i]!=ry[i]),None))
        # Every in-object byte matters; outside bytes cannot affect a slice verdict.
        for j in range(n):
            changed=bytearray(rx);changed[j]^=1
            if not (bytes(changed[:n]) != py):
                raise AssertionError()
        changed=bytearray(rx);changed[n]^=1
        if not (bytes(changed[:n]) == py):
            raise AssertionError()
    else:
        cx,ix=decode(x);cy,iy=decode(y)
        row.update(target_end=hex(frames[x]),reference_end=hex(frames[y]),
                   target_size=len(cx),reference_size=len(cy),target_sha256=sha(cx),reference_sha256=sha(cy),
                   raw_equal=cx==cy,verdict='reject-unequal-extents' if len(cx)!=len(cy) else 'unresolved-distinct-callee')
    rows.append(row)
if not (any(r.get('verdict') == 'reject-unequal-extents' for r in rows)):
    raise AssertionError()
# Independently licensed compiled source slice; no complete mutable registry pin.
src=INPUT['retired_record']['record']['source']
source=(ROOT/src['path']).read_bytes()[src['offset']:src['offset']+src['length']]
if not (sha(source)==src['body_sha256']):
    raise AssertionError()
masked_source=bytearray(source)
for off,_,_ in ra:
    masked_source[off:off+4]=bytes(4)
if not (bytes(masked_source)==na):
    raise AssertionError()
for index in [0,len(ba)-1]:
    altered=bytearray(na);altered[index]^=1
    if not (bytes(altered)!=nb):
        raise AssertionError()
for va,n in [(A,0),(A,-1),(0xffffffffffffffff,1)]:
    try:read(va,n)
    except ValueError:pass
    else:raise AssertionError('invalid read accepted')
textsec=next(s for s in secs if s['name']=='.text')
try:read(textsec['address']+textsec['size']-1,2)
except ValueError:pass
else:raise AssertionError('section crossing accepted')
# Full decode boundary negative: a final partial instruction must not be accepted.
if not (sum(i.size for i in md.disasm(ba[:-2],A)) != len(ba[:-2])):
    raise AssertionError()
result={'target_sha256':sha(raw),'roots':[{'start':hex(a),'end':hex(frames[a]),'sha256':sha(read(a,frames[a]-a))} for a in (A,B)],
        'root_masks':[hex(r[0]) for r in ra],'local_branches':la,'destinations':rows,
        'verdict':'exact copy rejected; literal objections corrected; no promotion',
        'controls':'PASS: all literal bytes, adjacent bytes, first/final body bytes, incomplete decode, invalid and cross-section reads'}
if sys.argv[1:] == ['--record']:
    (HERE/'observations.json').write_text(json.dumps(result,indent=2)+'\n')
else:
    if not (not sys.argv[1:]):
        raise AssertionError()
    if not (result == json.loads((HERE/'observations.json').read_text())):
        raise AssertionError()
print(json.dumps(result,indent=2))
