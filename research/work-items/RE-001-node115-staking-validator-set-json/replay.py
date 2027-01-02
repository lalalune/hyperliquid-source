"""Identify two dependency readers on the Staking JSON frontier."""
import csv
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
OLD = Path("research/work-items/RE-001-node115-seven-component-closure")
sys.path.insert(0, str(OLD))
from hip3 import base, resolve, sha
import frames

# band, Staking and two call PCs, set, EpochState and two call PCs
BANDS = [
    ("low70", 0x1ea22a0, (0x1ea278a, 0x1ea3c2a), 0x1e28ea0, 0x1f31850, (0x1ea2a71, 0x1ea3658)),
    ("high70", 0x408c260, (0x408c7ba, 0x408dc63), 0x3fca6f0, 0x40daed0, (0x408c8ce, 0x408d647)),
]
SIZES = {0x1e28ea0: 1212, 0x3fca6f0: 1260}


# Reuse the object relocation lookup from RE-001-node115-agent-map-default/unwind.py.
def frame(pair):
    obj,fn=pair
    (sec,)=[i for i,s in enumerate(obj.sections) if s.name=='.eh_frame']
    (off,)=[x-8 for x,(k,s,d) in obj.relocs[sec].items()
            if k==2 and s['st_shndx']==fn[3] and s['st_value']+d==fn[4]]
    path=obj.sections[sec].stream.name
    raw=subprocess.check_output(['readelf','-W','--debug-dump=frames-interp',path],text=True)
    cies={}
    for block in raw.split('\n\n'):
        lines=[' '.join(x.split()) for x in block.strip().splitlines()]
        if not lines:
            continue
        m=re.match(r'([0-9a-f]+) \w+ \w+ CIE (.*)',lines[0])
        if m:
            cies[m[1]]=[m[2]]+lines[1:]
        m=re.match(r'(\w+) \w+ \w+ FDE cie=(\w+) pc=(\w+)\.\.(\w+)',lines[0])
        if m and int(m[1],16)==off:
            start,end=int(m[3],16),int(m[4],16)
            if not (start==fn[4] and end-start==len(fn[1])):
                raise AssertionError()
            rows=[]
            for line in lines[1:]:
                pc,rest=line.split(' ',1)
                rows.append(line if pc=='LOC' else hex(int(pc,16)-start)+' '+rest)
            return dict(cie=cies[m[2]],length=end-start,rows=rows)
    raise ValueError(off)


def select(label):
    found = {}
    folder = Path('work/json5') / label / 'x86_64-unknown-linux-gnu/release/deps'
    for p in base.objects(folder, 'alt_state_decode'):
        if b'Validator' not in p.read_bytes():
            continue
        obj = base.Obj(p)
        for f in obj.funcs:
            if 'deserialize_struct' not in f[0] and 'deserialize_seq' not in f[0]:
                continue
            if not any(k in f[0] for k in ('Validator', 'Staking', 'EpochState')):
                continue
            name = base.demangle([f[0]])[0]
            if 'serde_json::read::StrRead' not in name:
                continue
            for key, fragment in [('parent','::staking::Staking as '),
                                  ('epoch','::staking::EpochState as '),
                                  ('set','SeqVisitor<alt_state_decode::Validator>'),
                                  ('other','SeqVisitor<alt_state_decode::CValidator>')]:
                if fragment in name:
                    if not (key not in found):
                        raise AssertionError()
                    found[key] = obj, f
    if not (set(found) == {'parent','epoch','set','other'}):
        raise AssertionError()
    return found


def referent(obj, sym):
    name = sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')
    return base.demangle([name])[0] if name.startswith('_R') else name


def check_fields(t, a, obj, f):
    counts, bad, _ = base.operand_check(t, obj, f, a)
    if not (not bad and counts['function'] == 13 and counts['got-external'] == 1):
        raise AssertionError()
    locations, tables, fields = [], [], []
    for off, k, sym, add in f[2]:
        b = resolve(t, a + off) - 4 - add
        symbol = referent(obj, sym)
        row = dict(offset=off, kind=k, addend=add, target=hex(b))
        if k == 2:
            if b in t.rel:
                length, line, column = struct.unpack('<QII', t.read(b + 8, 16))
                file = t.read(t.rel[b], length).split(b'/')[-3:]
                if not (file[:2] == [b'serde_json', b'src']):
                    raise AssertionError()
                locations.append([file[-1].decode(),line,column])
                row['location'] = locations[-1]
            else:
                if not (t.read(b, 24) == struct.pack('<QQQ', 0, 0, 1)):
                    raise AssertionError()
                method = t.rel[b + 24]
                if not (t.fde[method] == method + 25):
                    raise AssertionError()
                literal = resolve(t, method + 14)
                if not (t.read(method+18,7).hex() == 'ba0a000000ffe0'):
                    raise AssertionError()
                if not (t.read(literal, 10) == b'a sequence' != t.read(literal + 1, 10)):
                    raise AssertionError()
                tables.append([hex(b),hex(method),hex(literal)])
                row['expected'] = tables[-1]
        elif k == 4:
            if not (b in t.fde or (b == 0x63f0a50 and symbol == '_Unwind_Resume')):
                raise AssertionError()
            row['symbol'] = symbol
        else:
            if not (k == 9):
                raise AssertionError()
            row['symbol'] = symbol
            if b in t.rel:
                if not (t.rel[b] in t.fde):
                    raise AssertionError()
                row['resolved'] = hex(t.rel[b])
            else:
                if not (b == 0x64dfb50 and symbol == 'memcmp'):
                    raise AssertionError()
                if not (t.read(a+off-15,15).hex() == 'ba20000000488dbc24a0000000ff15'):
                    raise AssertionError()
        fields.append(row)
    if not (len(tables) == 1 and locations == [['read.rs',570,9],['de.rs',1750,17],['de.rs',1750,17]]):
        raise AssertionError()
    return fields


def compare(t, band, suffix, rows, programs, offset):
    label, parent, sites, a, epoch, more = band
    pairs = select(label + suffix)
    obj, f = pairs['set']
    n = len(f[1])
    name = base.demangle([f[0]])[0]
    if not ('BTreeSet' in name and 'deserialize_seq' in name):
        raise AssertionError()
    if not (n == SIZES[a] and t.fde[a] == a+n and a+1 not in t.fde):
        raise AssertionError()
    if not (rows[a]['proposed'] == '-' and int(rows[a]['referrers']) == 1):
        raise AssertionError()
    if not (rows[a]['sample'] == hex(parent)):
        raise AssertionError()
    calls = []
    for child, pcs in [(a, sites), (epoch, more)]:
        if not (int(rows[child]['end'],16) == t.fde[child]):
            raise AssertionError()
        for pc in pcs:
            if not (parent <= pc <= t.fde[parent]-5 and t.read(pc,1) == b'\xe8'):
                raise AssertionError()
            if not (resolve(t,pc+1) == child != resolve(t,pc+2)):
                raise AssertionError()
            calls.append([hex(pc), t.read(pc,5).hex(), hex(child)])
    if not (rows[parent]['proposed'] == rows[epoch]['proposed'] == 'staking'):
        raise AssertionError()
    # Compare topology without assuming instruction alignment inside unmatched parents.
    parent_obj, reader = pairs['parent']
    source_calls = []
    for key in ['set', 'epoch']:
        other, child = pairs[key]
        if not (other is parent_obj):
            raise AssertionError()
        for off, kind, sym, add in reader[2]:
            if kind == 4 and (sym['st_shndx'], sym['st_value']) == (child[3],child[4]):
                if not (add == -4 and reader[1][off-1] == 0xe8):
                    raise AssertionError()
                source_calls.append((off-1,key))
    source_calls.sort()
    if not ([key for _,key in source_calls] == ['set','epoch','epoch','set']):
        raise AssertionError()
    if not ([v[2] for v in sorted(calls,key=lambda v:int(v[0],16))] == list(map(hex,[a,epoch,epoch,a]))):
        raise AssertionError()
    constants = {}
    for addr, value in [(parent,3153600000),(epoch,0xf6401a)]:
        code = t.read(addr,t.fde[addr]-addr)
        offsets = [m.start() for m in re.finditer(re.escape(struct.pack('<I',value)),code)]
        if not (len(offsets)==2):
            raise AssertionError()
        constants[hex(addr)] = dict(value=value, offsets=offsets)
    misses = {}
    for key, addr in [('parent',parent),('epoch',epoch),('other',a)]:
        g = pairs[key][1]
        if not (len(g[1]) != t.fde[addr] - addr):
            raise AssertionError()
        misses[key] = dict(start=hex(addr),end=hex(t.fde[addr]),source_length=len(g[1]),
                           source_sha256=sha(g[1]),target_sha256=sha(t.read(addr,t.fde[addr]-addr)))
    fields = check_fields(t,a,obj,f)
    code = t.read(a,n)
    masks = base.rows_for(f)
    r = base.byte_progress.compare(f[1],code,masks)
    if not (r['relocation_qualified'] and not r['raw_equal']):
        raise AssertionError()
    if not (r['non_relocation_bytes'] == n - 4*len(fields)):
        raise AssertionError()
    for x in range(n):
        if any(m['offset'] <= x < m['offset']+4 for m in masks):
            continue
        corrupt = code[:x] + bytes([code[x]^1]) + code[x+1:]
        if not (not base.byte_progress.compare(f[1],corrupt,masks)['relocation_qualified']):
            raise AssertionError()
    if not (frame((obj,f)) == programs[a]):
        raise AssertionError()
    w = dict(component='staking',dependency='vendored-crates',start=a,end=t.fde[a],
             symbol='serde_json StrRead deserialize_seq BTreeSet<Validator> from Staking',
             raw_equal_bytes=r['raw_equal_bytes'],target_body_sha256=sha(code),
             body_sha256=sha(f[1]),offset=offset,relocations=masks)
    return w, dict(label=label, symbol=name, fields=fields, calls=calls, frame=programs[a],
                   comparison=r, extent_mismatches=misses,
                   source_calls=source_calls, target_constants=constants), f[1]


if __name__ == '__main__':
    t = base.Target()
    programs = frames.read('artifacts/node/115/hl-node', SIZES)
    with (OLD/'members.tsv').open() as stream:
        rows = {int(x['start'],16):x for x in csv.DictReader(stream,delimiter='\t')}
    blob, windows, details = b'', [], []
    for band in BANDS:
        result = compare(t,band,'',rows,programs,len(blob))
        if not (result == compare(t,band,'b',rows,programs,len(blob))):
            raise AssertionError()
        w, d, b = result
        windows.append(w)
        details.append(d)
        blob += b
        print(hex(w['start']), w['raw_equal_bytes'], d['comparison']['non_relocation_bytes'],len(b))
    doc = dict(target_sha256=base.SHA,windows=windows,details=details,windows_total=len(windows),
               bytes_total=len(blob),raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows))
    for file, data in [('bodies.bin',blob),('census.json',(json.dumps(doc,indent=1,sort_keys=True)+'\n').encode())]:
        path = HERE/file
        if '--write' in sys.argv:
            path.write_bytes(data)
        if not (path.read_bytes() == data):
            raise AssertionError()
    base.HERE = HERE
    base.verify()
