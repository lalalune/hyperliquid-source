#!/usr/bin/env python3
"""Callee trees (direct and GOT calls) and referenced strings of node 115 functions (Refs 11389).
G=slot,slot: resolve GOT slots and print callee trees to depth 3 with owners.tsv owner and crate Locations.
S=addr,addr: print the strings a function references (RIP-relative, and * for RELATIVE-pointed).
"""
import sys,bisect,gzip,importlib.util
from pathlib import Path
import os
os.chdir(Path(__file__).resolve().parents[3])
spec=importlib.util.spec_from_file_location('ow','research/work-items/RE-002-i11389-remaining-owners/owners.py')
argv=sys.argv; sys.argv=[argv[0]]
ow=importlib.util.module_from_spec(spec); spec.loader.exec_module(ow)
rows=[l.rstrip('\n').split('\t') for l in gzip.open('research/work-items/RE-001-node115-function-owners/owners.tsv.gz','rt')][1:]
fn=sorted((int(r[0],16),int(r[1],16),r[5]) for r in rows); fs=[f[0] for f in fn]
def fof(a):
    j=bisect.bisect_right(fs,a)-1
    return fn[j] if j>=0 and fn[j][0]<=a<fn[j][1] else None
def callees(f, depth, seen):
    out=[]
    for ins in ow.md.disasm(ow.rd(f[0],f[1]-f[0]),f[0]):
        if ins.mnemonic in ('call','jmp') and ins.operands and ins.operands[0].type==ow.capstone.x86.X86_OP_IMM:
            g=fof(ins.operands[0].imm)
            if g and g!=f and g[0] not in seen:
                seen.add(g[0]); L=sorted({(x[1] if x[0]=='crate' else x[1].split(':')[0]) for x in ow.locations(g[0],g[1]-g[0])})
                print('  '*depth,hex(g[0]),g[1]-g[0],g[2],L[:5]); 
                if depth<2: callees(g,depth+1,seen)


def got(slot): return ow.rel.get(slot)
def gcallees(f, depth, seen):
    for ins in ow.md.disasm(ow.rd(f[0],f[1]-f[0]),f[0]):
        if ins.mnemonic not in ('call','jmp') or not ins.operands: continue
        op=ins.operands[0]; tg=None
        if op.type==ow.capstone.x86.X86_OP_IMM: tg=op.imm
        elif op.type==ow.capstone.x86.X86_OP_MEM and op.mem.base==ow.capstone.x86.X86_REG_RIP: tg=got(ins.address+ins.size+op.mem.disp)
        g=fof(tg) if tg else None
        if g and g!=f and g[0] not in seen:
            seen.add(g[0]); L=sorted({(x[1] if x[0]=='crate' else x[1].split(':')[0]) for x in ow.locations(g[0],g[1]-g[0])})
            print('  '*depth,hex(g[0]),g[1]-g[0],g[2],L[:6])
            if depth<3: gcallees(g,depth+1,seen)
import os
if os.environ.get('G'):
    for a in os.environ['G'].split(','):
        tg=got(int(a,16)); f=fof(tg); print('== slot',a,'->',hex(tg),f[1]-f[0],f[2]); gcallees(f,1,{f[0]})


if os.environ.get('S'):
    for a in os.environ['S'].split(','):
        f=fof(int(a,16)); out=set()
        for ins in ow.md.disasm(ow.rd(f[0],f[1]-f[0]),f[0]):
            for op in ins.operands:
                if op.type==ow.capstone.x86.X86_OP_MEM and op.mem.base==ow.capstone.x86.X86_REG_RIP:
                    t=ins.address+ins.size+op.mem.disp
                    for p,mark in ((t,''),(ow.rel.get(t),'*')):
                        q=ow.rd(p,40) if p else None
                        if q:
                            z=q.split(bytes(1))[0]
                            if len(z)>=6 and all(32<=c<127 for c in z): out.add(mark+z.decode())
        print('strings',hex(f[0]),sorted(out))
