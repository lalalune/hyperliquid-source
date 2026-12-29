"""Compare inner router arm prefixes with only emitted ELF relocations."""
import csv
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
P = HERE.parent
sys.path.insert(0, str(P/'reply-release'))
from check import build, v, require


def compare(node, obj, name):
    base, table, length = v.SWITCHES[name]
    record, body, rows = v.switch(node, obj, name, 0)
    with (P/'arms.tsv').open() as f:
        pinned = [r for r in csv.reader(f, delimiter='\t') if r[0] == name]
    require([[str(x) for x in r] for r in rows] == pinned, 'arm binding drift')
    target = node.blob[node.offset(base):node.offset(base)+length]
    source, native = v.decode(body, 0), v.decode(target, base)
    refs = {r['offset']: r for r in record['relocations']}
    spans, exact, calls = [], [], []
    for row in rows[1:]:
        _, tag, variant, arm, start, _, pc, slot, dest, pos, method, _ = row
        arm, start, pc, pos = [int(a, 16) for a in (arm, start, pc, pos)]
        a, b = source[pos], native[pc]
        require(a.size == b.size and a.mnemonic == b.mnemonic == 'call', 'call form')
        end = pos + a.size
        if tag == 52:
            require(v.dest(a) == 0 and v.dest(b) == base, 'recursive target')
        else:
            r = refs[end-4]
            kind, addr = (4, dest) if slot == '-' else (9, slot)
            require((r['method'],r['kind'],r['target_va']) == (method,kind,addr), 'binding')
            field = int(addr,16) + r['addend'] - (pc+b.size-4)
            call = a.bytes[:-4] + struct.pack('<i', field)
            require(call == b.bytes, 'placed call')
            require(call[:-4] + struct.pack('<i', field+1) != b.bytes, 'shifted binding')
            calls.append(dict(tag=tag,pc=hex(pc),raw=a.bytes.hex(),placed=call.hex(),target=b.bytes.hex(),ref=r))
        # Tag 63 has a cold continuation. Tag 91 shares the tag 62 call.
        if tag in (63,91):
            def halves(code, entry):
                path = v.walk(code, entry)[2]
                [branch] = [i for i in path if i.mnemonic.startswith('j')]
                return branch.address+branch.size, int(branch.op_str,0)
            cut, tail = halves(source,start)
            stop, cont = halves(native,arm)
            pairs = [(start,cut,arm,stop),(tail,end,cont,pc+b.size)]
            if tag == 91:
                require(rows[62][6:11] == row[6:11], 'deposit alias')
                pairs.pop()
        else:
            pairs = [(start,end,arm,pc+b.size)]
        for lo, hi, va, limit in pairs:
            raw = body[lo:hi]
            wanted = target[va-base:limit-base]
            placed = bytearray(raw)
            used = []
            for off, ref in refs.items():
                if lo <= off < hi:
                    require(off+4 <= hi, 'split relocation')
                    field = int(ref['target_va'],16) + ref['addend'] - (va+off-lo)
                    struct.pack_into('<i',placed,off-lo,field)
                    used.append(ref)
            require(raw and wanted and hi <= len(body) and limit <= base+length, 'range')
            if placed == wanted:
                exact.append(tag)
                placed[0] ^= 1
                require(placed != wanted, 'opcode control')
                placed[0] ^= 1
            spans.append(dict(tag=tag,variant=variant,offset=lo,va=hex(va),file=node.offset(va),
                              raw=raw.hex(),placed=placed.hex(),target=wanted.hex(),refs=used))
    for key in ('offset','file'):
        ranges = sorted((s[key],s[key]+len(bytes.fromhex(s['raw' if key=='offset' else 'target']))) for s in spans)
        require(all(x[1]<=y[0] for x,y in zip(ranges,ranges[1:])), 'overlap')
    print(name,hex(base),len(body),length,'calls',len(calls),'exact',len(exact),
          'bytes',sum(len(s['target'])//2 for s in spans if s['placed']==s['target']),
          'misses',[s['tag'] for s in spans if s['placed']!=s['target']])
    require(len(calls)==90 and len({c['pc'] for c in calls})==89, 'call count')
    require([s['tag'] for s in spans if s['placed']!=s['target']] ==
            [41,47,52,61,63,63,64,74,75,91], 'unexpected mismatch set')
    return dict(spans=spans,calls=calls)


if __name__ == '__main__':
    node = v.read_target(v.NODE.read_bytes())
    obj, repeat = build(tests=True), build()
    out = dict(sha256=v.SHA,flags=v.FLAGS)
    print(v.SHA,v.FLAGS)
    for name in ('direct','timed'):
        require(obj.function(name)==repeat.function(name), 'build drift')
        out[name] = compare(node,obj,name)
    (HERE/'spans.json').write_text(json.dumps(out,indent=1)+'\n', encoding="utf-8")
