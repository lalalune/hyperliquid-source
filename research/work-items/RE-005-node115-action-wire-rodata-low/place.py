"""place.py PATH...: take the relocatable objects (also inside archives) below PATH and pair their functions with the
#115 functions that use a wanted read-only object: same size and equal bytes outside the compiled relocation fields.
Each PC32 relocation of a paired function gives the #115 address of a compiled data symbol; the complete input piece
around it (section, NUL-terminated entry or merge constant) is compared there. Results are merged into the file $HITS.
The wanted objects and the functions that use them are in wanted.json. Environment: STEP names the build step."""
import collections, hashlib, json, os, struct, sys
from pathlib import Path
H = Path(__file__).resolve().parent; R = H
while not (R/'artifacts').is_dir() or not (R/'research').is_dir(): R = R.parent
sys.path[:0] = [str(R/'research/work-items/RE-002-node115-data-objects')]
import objects

def _strict_object_pairs_264_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


ELF = open(R/'artifacts/node/115/hl-node', 'rb').read()
shoff = struct.unpack_from('<Q', ELF, 40)[0]; es, n, sx = struct.unpack_from('<HHH', ELF, 58)
SH = [struct.unpack_from('<IIQQQQIIQQ', ELF, shoff+i*es) for i in range(n)]
nm = lambda o: ELF[SH[sx][4]+o:ELF.index(b'\0', SH[sx][4]+o)].decode()
SEC = [(s[3], s[3]+s[5], s[4], nm(s[0])) for s in SH if s[3] and s[1] != 8]
def sec(a):
    for lo, hi, off, name in SEC:
        if lo <= a < hi: return name, off+a-lo
    return None, None
def rd(a, k):
    s, o = sec(a)
    return ELF[o:o+k] if s and sec(a+k-1)[0] == s else b''
HITS = Path(os.environ.get('HITS', R/'work/aw-rodata-low-hits.json'))
LIST = json.load(open(H/'wanted.json'), object_pairs_hook=_strict_object_pairs_264_2334); INFO = LIST['functions']; want = sorted(int(t, 16) for t in LIST['wanted'])
bysize = collections.defaultdict(list)
for a, v in INFO.items(): bysize[v[0]].append(int(a, 16))
width = lambda k: 8 if k == 1 else 4
def piece(obj, ro, inner):
    """(start, bytes, kind) of the input piece that holds offset inner."""
    name, typ, flags, _, size, ent, align = obj.secs[ro]; body = obj.body(ro)
    if flags & objects.MERGE and flags & objects.STRINGS:
        b = body.rfind(b'\0', 0, inner)+1; e = body.index(b'\0', inner)+1
        return b, body[b:e], 'string'
    if flags & objects.MERGE:
        b = inner//ent*ent; return b, body[b:b+ent], 'cst%d' % ent
    return 0, body, 'section'
def cover(refs):
    return {t for r in refs if r['equal'] and r['plain'] for t in want if r['start'] <= t < r['start']+r['size']}
def main(paths):
    hits = json.load(open(HITS), object_pairs_hook=_strict_object_pairs_264_2334) if HITS.exists() else {}
    before = {t for v in hits.values() for m in v for t in cover(m['refs'])}
    step = os.environ.get('STEP', ''); unresolved = collections.Counter(); newpair = 0; near = {}
    pool = list(objects.load([Path(p) for p in paths])); defs = collections.defaultdict(list)
    for o1 in pool:
        for nme, i in o1.globals.items():
            if o1.syms[i][3] < len(o1.secs) and not o1.secs[o1.syms[i][3]][2] & objects.EXEC: defs[nme].append((o1, i))
    for obj in pool:
        for i, f in obj.funcs:
            for va in bysize.get(f[5], ()):
                s, off, size = f[3], f[4], f[5]
                rel = [[o-off, k, y, a] for o, k, y, a in obj.rela(s) if off <= o < off+size]
                b, t = bytearray(obj.body(s)[off:off+size]), bytearray(rd(va, size))
                for o, k, y, a in rel: b[o:o+width(k)] = t[o:o+width(k)] = bytes(width(k))
                if b != t:
                    d = sum(x != y for x, y in zip(b, t)); k = hex(va)
                    if k not in hits and d*8 < size and d < near.get(k, (size,))[0]: near[k] = (d, size, f[0][:90])
                    continue
                refs = []
                for o, k, y, a in rel:
                    if k != 2: continue
                    ho, sy = obj, obj.syms[y]
                    sva = va+o+struct.unpack('<i', rd(va+o, 4))[0]-a   # #115 address of the symbol
                    if sy[3] == 0:   # defined by another object of the same link
                        d = defs.get(sy[0], [])
                        if len({(h.body(h.syms[j][3]), h.secs[h.syms[j][3]][2]) for h, j in d}) == 1: ho, j = d[0]; sy = ho.syms[j]
                        else:
                            if any(sva-64 <= x <= sva+64 for x in want): unresolved[sy[0][:60]] += 1
                            continue
                    ro = sy[3]
                    if not 0 < ro < len(ho.secs) or ho.secs[ro][2] & objects.EXEC or not ho.secs[ro][4]: continue
                    p0, body, kind = piece(ho, ro, min(sy[4], ho.secs[ro][4]-1)); start = sva-sy[4]+p0
                    data, cells, plain = bytearray(body), [], True
                    for x, kk, yy, aa in ho.rela(ro):
                        if not p0 <= x < p0+len(body): continue
                        z = ho.syms[yy]
                        if kk == 2 and ho is obj and z[3] == s:
                            v = (0 if z[1] == 3 else z[4])-off; cells.append([x-p0, v, aa])
                            data[x-p0:x-p0+4] = struct.pack('<i', va+v+aa-(start+x-p0))
                        else: plain = False
                    refs.append(dict(start=start, size=len(body), equal=bytes(data) == rd(start, len(data)), plain=plain, kind=kind, input=ho.secs[ro][0],
                                     align=ho.secs[ro][6], cells=cells, offset=o, addend=a, inner=sy[4]-p0, compiled=body.hex() if any(start <= x < start+len(body) for x in want) else ''))
                got = cover(refs); old = hits.setdefault(hex(va), []); bad = sum(r['plain'] and not r['equal'] for r in refs)
                if any(m['differ'] <= bad and got <= cover(m['refs']) for m in old): continue
                old[:] = [m for m in old if not (bad <= m['differ'] and cover(m['refs']) <= got)]
                old.append(dict(size=size, symbol=f[0], object=obj.name, step=step, differ=bad, checked=len(refs), masked_sha256=hashlib.sha256(b).hexdigest(),
                                fields=[[o, k, a] for o, k, y, a in rel], refs=[r for r in refs if r['compiled']])); newpair += 1
    json.dump(hits, open(HITS, 'w'))
    now = {t for v in hits.values() for m in v for t in cover(m['refs'])}
    print(f'{len(pool)} objects, {newpair} new pairs, functions {len(hits)}/{len(INFO)}, wanted objects placed {len(before)} -> {len(now)} of {len(want)}', dict(unresolved.most_common(3)))
    for va, v in near.items():
        if va not in hits: print('  near, not used', va, *v)
    for va, ms in hits.items():
        for m in ms:
            if m['step'] == step and m['differ']: print('  not a full twin', va, m['differ'], 'of', m['checked'], m['symbol'][:100])
if __name__ == '__main__': main(sys.argv[1:])
