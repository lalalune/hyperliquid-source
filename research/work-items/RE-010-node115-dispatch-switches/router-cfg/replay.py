"""Pair both inner switch CFGs including exception edges (static only)."""
from collections import Counter
from pathlib import Path
import json
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
P = HERE.parent
sys.path.insert(0, str(P/'reply-release'))
from check import build, require, v
eh = runpy.run_path(str(P/'unwind/check.py'))


def stack(ins, tag):
    op = ins.op_str
    if op == 'rsp, 0x128' and ins.mnemonic in ('add', 'sub'):
        return ins.mnemonic, 'rsp, 0x118'
    if tag in (41, 47, 74):
        op = op.replace('[rsp + 0x80]', '[rsp + 0x100]').replace('[rsp + 0x70]', '[rsp + 0xf0]')
    if tag == 63:
        op = op.replace('[rsp + 0x120]', '[rsp + 0x10]')
        if op == 'xmmword ptr [rsp + 0x110], xmm0':
            op = 'xmmword ptr [rsp], xmm0'
        if (ins.mnemonic, op) == ('lea', 'rcx, [rsp + 0x110]'):
            return 'mov', 'rcx, rsp'
    if tag is None:
        for src, dst in [(240,264), (248,272), (256,240), (264,248)]:
            if f'[rsp + {src:#x}]' in op:
                op = op.replace(f'[rsp + {src:#x}]', f'[rsp + {dst:#x}]')
                break
    return ins.mnemonic, op


def pair(body, target, base, rows, refs, pads, native_pads):
    codes = v.decode(body, 0), v.decode(target, base)
    seen = [set(), set()]
    pending = [(0,base,None,None,None)]
    visited, matches = set(), []
    used = set()

    def step(side, pc, al):
        code = codes[side]
        path = []
        while True:
            require(pc in code and pc not in path, 'invalid jump')
            i = code[pc]
            seen[side].add(pc)
            path.append(pc)
            if i.mnemonic == 'jmp' and i.op_str.startswith('0x'):
                pc = int(i.op_str, 16)
            elif i.mnemonic == 'mov' and i.op_str in ('al, 0xe', 'al, 0xf'):
                al = int(i.op_str[4:], 16)
                pc += i.size
            else:
                return i, al, path

    while pending:
        state = pending.pop()
        if state in visited:
            continue
        visited.add(state)
        a,b,tag,x,y = state
        i,x,left = step(0,a,x)
        j,y,right = step(1,b,y)
        p,q = i.address,j.address
        u,w = p+i.size,q+j.size
        for ins, al in [(i,x),(j,y)]:
            if al is not None:
                require(ins.mnemonic in ('je','jne','movaps') or
                        ins.op_str in ('word ptr [rsp], 0x1a2','byte ptr [rsp + 0x70], al'),
                        'unexpected live al')
        kind = 'raw'
        edges = []
        if i.mnemonic == 'jmp':
            require(i.bytes == j.bytes and i.op_str == 'rcx' and tag is None, 'switch')
            edges = [(int(r[4],16),int(r[3],16),r[1],None,None) for r in rows]
            kind = 'table'
        elif i.mnemonic.startswith('j'):
            require(j.mnemonic == i.mnemonic or {j.mnemonic,i.mnemonic} == {'je','jne'}, 'condition')
            dst = [int(j.op_str,16), w]
            if i.mnemonic != j.mnemonic:
                dst.reverse()
            edges = [(int(i.op_str,16),dst[0],tag,x,y),(u,dst[1],tag,x,y)]
            kind = 'branch'
        elif i.mnemonic == 'call' or 'rip' in i.op_str:
            require(i.size == j.size and i.bytes[:-4] == j.bytes[:-4], 'reference form')
            if tag == 52 and i.mnemonic == 'call':
                require(v.dest(i) == 0 and v.dest(j) == base, 'recursive edge')
                kind = 'recursive'
            else:
                r = refs[u-4]
                used.add(u-4)
                disp = int(r['target_va'],16) + r['addend'] - (w-4)
                require(struct.pack('<i',disp) == j.bytes[-4:], 'binding')
                kind = 'placed'
            if i.mnemonic == 'call':
                require(x is y is None, 'pending discriminant')
                tag = None
                require(bool(pads.get(p)) == bool(native_pads.get(q)), 'pad mismatch')
                if pads.get(p):
                    edges.append((pads[p],native_pads[q],None,None,None))
                if kind == 'placed' and r['method'] in ('_Unwind_Resume','panic_in_cleanup'):
                    pending.extend(edges)
                    matches.append([left,right,kind,edges])
                    continue
        elif i.op_str.startswith('byte ptr [rsp + 0x70],'):
            def value(ins, al):
                require(ins.mnemonic == 'mov' and ins.op_str.startswith('byte ptr [rsp + 0x70], '), 'store')
                val = ins.op_str.split(', ')[1]
                return al if val == 'al' else int(val,16)
            require(value(i,x) == value(j,y) in (14,15), 'reply byte')
            x = y = None
            kind = 'reply'
        elif i.bytes != j.bytes:
            require(stack(i,tag) != (i.mnemonic,i.op_str) and stack(i,tag) == (j.mnemonic,j.op_str), f'stack {p:x} {q:x} {tag} {i} {j}')
            kind = 'stack'
        if i.mnemonic != 'ret' and kind not in ('branch','table'):
            edges.append((u,w,tag,x,y))
        pending.extend(edges)
        matches.append([left,right,kind,edges])
    require(used == set(refs), 'reference coverage')
    for code, reached in zip(codes, seen):
        require(set(code) == reached, f'unreached {set(code)-reached}')
    return matches


def compare(n,o,name):
    rec,body,rows = v.switch(n,o,name,0)
    base,_,size = v.SWITCHES[name]
    a = n.offset(base)
    target = n.blob[a:a+size]
    refs = {r['offset']:r for r in rec['relocations']}
    def pads(raw, code, origin, methods):
        calls = eh['audit'](raw,code,origin,methods)['calls']
        return {origin+p:origin+pad for group in calls.values() for p,_,pad in group if pad}
    src = pads(eh['table'](o,name),body,0,{k:r['method'] for k,r in refs.items()})
    dst = pads(eh['native'](n,base,size)[0],target,base,
               {int(r['target_va'],16):r['method'] for r in refs.values()})
    def run(buf):
        return pair(body,buf,base,rows,refs,src,dst)
    pairs = run(target)
    counts = Counter(r[2] for r in pairs)
    print(name, len(body),len(target),len(v.decode(body,0)),len(v.decode(target,base)),dict(counts))
    code = v.decode(target,base)
    tests = {}
    for left,right,kind,_ in pairs:
        j = code[right[-1]]
        if kind == 'branch' and j.mnemonic == 'jne':
            tests.setdefault('redirect',j.address+j.size-1)
        if j.op_str == 'word ptr [rsp], 0x1a2':
            tests['comparison-'+hex(j.address)] = j.address+j.size-2
        if kind in ('recursive','placed','stack','reply'):
            tests.setdefault(kind,j.address+j.size-1)
    require(len(tests) == 8,'control coverage')
    for label,va in tests.items():
        bad = bytearray(target)
        bad[va-base] ^= 1
        try:
            run(bytes(bad))
        except ValueError as e:
            print(label,hex(va),'rejected',str(e).split()[0])
        else:
            raise ValueError('accepted '+label)
    rec.update(source=body.hex(),target=target.hex(),pairs=pairs)
    return rec


if __name__ == '__main__':
    n = v.read_target(v.NODE.read_bytes())
    o,repeat = build(tests=True),build()
    report = dict(sha=v.SHA,flags=v.FLAGS)
    for name in ('direct','timed'):
        require(o.function(name) == repeat.function(name) and
                eh['table'](o,name) == eh['table'](repeat,name), 'build drift')
        report[name] = compare(n,o,name)
    (HERE/'graphs.json').write_text(json.dumps(report,separators=(',',':'))+'\n', encoding="utf-8")
