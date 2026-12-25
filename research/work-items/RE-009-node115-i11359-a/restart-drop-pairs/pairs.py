# SPDX-License-Identifier: MIT
"""Compare static ELF referents, including equal displacements at unequal VAs."""
import sys
from pathlib import Path
from capstone import CS_GRP_JUMP, CS_GRP_CALL
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"marker-continuation"))
from replay import body, code, data, rows, cs, record, expect, subprocess, hashlib


def references(i):
    if i.group(CS_GRP_CALL) or i.group(CS_GRP_JUMP):
        if i.operands[0].type == X86_OP_IMM:
            return "branch", i.operands[0].imm, i.imm_offset, i.imm_size
    for op in i.operands:
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
            return "rip", i.address+i.size+i.disp, i.disp_offset, i.disp_size
    return None


def compare(a,b,x,y,verbose):
    if len(x)!=len(y):
        return "extent", []
    edges=[]
    left=list(cs.disasm(x,a))
    right=list(cs.disasm(y,b))
    assert sum(i.size for i in left)==len(x)
    assert sum(i.size for i in right)==len(y)
    raw=sum(u==v for u,v in zip(x,y))
    if verbose:
        print("raw",raw,len(x))
    for i,j in zip(left,right,strict=True):
        u,v=i.bytes,j.bytes
        f,g=references(i),references(j)
        if f or g:
            if not (f and g and f[0]==g[0] and f[2:]==g[2:]):
                return "operand",edges
            kind,t,k,n=f
            w=g[1]
            if kind=="branch" and a<=t<a+len(x):
                if t-a!=w-b:
                    return "local",edges
            else:
                if verbose:
                    print(kind,hex(i.address),u.hex(),hex(t),hex(j.address),v.hex(),hex(w))
                if kind=="rip" and t!=w:
                    return "data",edges
                if t!=w:
                    edges.append((t,w))
                assert n==4
                u,v=u[:k]+u[k+n:],v[:k]+v[k+n:]
        elif verbose and i.mnemonic in ("call","jmp"):
            print("dynamic",hex(i.address),hex(j.address),i.op_str)
        if u!=v:
            if verbose:
                record(i)
                record(j)
            return "code",edges
    return "aligned",edges


def raw(a):
    return data[a-4096:int(rows[a][1],16)-4096]


def graph(root):
    todo=[root]
    results={}
    while todo:
        pair=todo.pop()
        if pair in results:
            continue
        a,b=pair
        print("pair",hex(a),hex(b))
        if a not in rows or b not in rows:
            results[pair]=("missing",[])
            continue
        x,y=raw(a),raw(b)
        print("bounds",rows[a][1],rows[b][1],len(x),len(y),
              hashlib.sha256(x).hexdigest(),hashlib.sha256(y).hexdigest())
        status,edges=compare(a,b,x,y,True)
        results[pair]=(status,edges)
        print("result",status)
        if status=="aligned":
            todo.extend(edges)
    good={p for p,(s,_) in results.items() if s=="aligned"}
    while True:
        reduced={p for p in good if set(results[p][1])<=good}
        if good==reduced:
            break
        good=reduced
    first=set(results[root][1])
    print("graph",len(results),"recursive static matches",len(good),
          "root distinct pairs",len(first),"matched",len(first&good))
    for a,b in sorted(first-good):
        print("open",hex(a),hex(b),results[a,b][0])
    return results,good


if __name__=="__main__":
    for r,end,site,dest in [(0x1b44f30,0x1b463a7,0x1b4600e,0x18802e0),
                            (0x4bacee0,0x4bae357,0x4badfbe,0x4854da0)]:
        body(r,end)
        for a,i in code.items():
            if site-13<=a<site+27:
                record(i)
        expect(site,"call "+hex(dest))
        expect(site+5,"mov esi, 0x27a8")
        assert references(code[site+15])[1]==0x64df4a0
    rel=subprocess.check_output(["readelf","-rW","artifacts/node/115/hl-node"],text=True)
    slot=[l for l in rel.splitlines() if l.startswith("00000000064df4a0 ")]
    assert len(slot)==1 and slot[0].split()[2:]==["R_X86_64_RELATIVE","635de30"]
    print(slot[0])
    body(0x635de30,0x635ded5)
    for a in [0x635de34,0x635de3b,0x635ded0]:
        record(code[a])
    root=(0x18802e0,0x4854da0)
    results,good=graph(root)
    assert results[root][0]=="aligned" and root not in good
    assert results[root][1].count((0x22fb890,0x5b0baa0))==2
    a,b=root
    for offset,reason in [(0x1880369-a,"code"),(0x1880345-a,"data"),(0x1880315-a,"local")]:
        y=bytearray(raw(b))
        y[offset]^=1
        got=compare(a,b,raw(a),bytes(y),False)[0]
        print("mutation",hex(b+offset),got)
        assert got==reason
    assert (len(results),len(good),len(set(results[root][1]) & good))==(290,13,3)
    for a,b in sorted(good):
        print("static",hex(a),hex(b),"direct" if (a,b) in results[root][1] else "nested")
