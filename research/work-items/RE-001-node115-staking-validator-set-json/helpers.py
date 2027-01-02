"""Compare one hop of section/symbol references from the Staking objects."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import subprocess
import sys

from replay import BANDS, HERE, base, resolve, select, sha, referent


def build(t, suffix):
    results = {}
    for label, _, _, a, _, _ in BANDS:
        folder = Path("work/json5") / (label+suffix) / "x86_64-unknown-linux-gnu/release/deps"
        obj, f = select(label+suffix)["set"]
        names = defaultdict(list)
        wanted = {s.name for _,_,s,_ in f[2] if not isinstance(s["st_shndx"], int)}
        for path in sorted(folder.glob("alt_state_decode_bin-*.rcgu.o.rcgu.o")):
            data = path.read_bytes()
            if not any(name.encode() in data for name in wanted):
                continue
            unit = base.Obj(path)
            for g in unit.funcs:
                if g[0] in wanted:
                    names[g[0]].append((unit,g))
        children = {}
        for off,k,s,d in f[2]:
            b = resolve(t,a+off)-4-d
            if k == 9:
                b = t.rel.get(b)
            if b not in t.fde:
                continue
            if hex(b) in children:
                # All repeated references must lead back to the same object symbol.
                if not (children[hex(b)]['symbol'] == referent(obj,s)):
                    raise AssertionError()
                children[hex(b)]['offsets'].append(off)
                continue
            size = t.fde[b]-b
            dst = t.read(b,size)
            row = children[hex(b)] = dict(offsets=[off],end=hex(t.fde[b]),target_sha256=sha(dst))
            if isinstance(s['st_shndx'],int):
                pairs = [(obj,h) for h in obj.funcs if h[3] == s['st_shndx'] and h[4] == s['st_value']]
            else:
                pairs = names[s.name]
            if not pairs:
                row.update(status='external',symbol=base.demangle([s.name])[0])
                continue
            ((unit,g),) = pairs
            row.update(symbol=base.demangle([g[0]])[0],source_bytes=len(g[1]),source_sha256=sha(g[1]))
            if len(g[1]) != size:
                row.update(status='extent')
                continue
            if b in (0x246fa80,0x392ffe0):
                # Retain the instruction order difference without normalizing it.
                row['moves'] = []
                for i in (0x43,0x1f4):
                    source, captured = g[1][i:i+8], dst[i:i+8]
                    if not (source.hex() == 'b8000000004889df'):
                        raise AssertionError()
                    if not (captured.hex() == '4889dfb800000000'):
                        raise AssertionError()
                    row['moves'].append([i,source.hex(),captured.hex()])
            masks = base.rows_for(g)
            result = base.byte_progress.compare(g[1],dst,masks)
            counts,bad,_ = base.operand_check(t,unit,g,b)
            status = 'raw' if result['raw_equal'] else 'reloc' if result['relocation_qualified'] else 'different'
            row.update(status='operand' if bad else status,operands=dict(counts),bad=bad,
                       fields=[[r['offset'],r['type'],r['addend']] for r in masks],
                       raw=result['raw_equal_bytes'],unmasked=result['non_relocation_bytes'],
                       raw_differences=result['raw_difference_offsets'],
                       differences=result['non_relocation_difference_offsets'])
        if not (len(children)==14 and sum(len(r['offsets']) for r in children.values()) in (20,21)):
            raise AssertionError()
        counts = Counter(r['status'] for r in children.values())
        if not (counts == dict(reloc=11,extent=1,different=1,external=1)):
            raise AssertionError()
        print(hex(a),counts,flush=True)
        results[hex(a)] = children
    return results


if __name__ == '__main__':
    target = base.Target()
    results = build(target,'')
    if not (results == build(target,'b')):
        raise AssertionError()
    # Cross-check the two external destinations against the dynamic symbol table.
    if not (target.read(0x63f0a50,2)==b'\xff\x25'):
        raise AssertionError()
    if not (resolve(target,0x63f0a52)==0x64ee178):
        raise AssertionError()
    lines = subprocess.check_output(['readelf','-Wr','artifacts/node/115/hl-node'],text=True)
    external = {}
    for slot, kind, name in [(0x64dfb50,'GLOB_DAT','memcmp@GLIBC_2.2.5'),
                             (0x64ee178,'JUMP_SLOT','_Unwind_Resume@GCC_3.0')]:
        (row,) = [r.split() for r in lines.splitlines() if r.startswith(f'{slot:016x} ')]
        if not (row[2]=='R_X86_64_'+kind and row[4:]==[name,'+','0']):
            raise AssertionError()
        external[hex(slot)] = row
    blob = json.dumps(dict(target_sha256=base.SHA,children=results,external=external),indent=1,sort_keys=True)+'\n'
    path = HERE/'helpers.json'
    if '--write' in sys.argv:
        path.write_text(blob)
    if not (path.read_text()==blob):
        raise AssertionError()
