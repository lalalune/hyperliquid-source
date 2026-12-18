"""Direct edges from the tracked JSON reader to the two Content visitors."""
from contextlib import ExitStack
from pathlib import Path
import json
import struct
import sys

from elftools.elf.elffile import ELFFile

sys.path.insert(0,'research/work-items/RE-002-h1-reader-import')
from reader import SHA, bindings, compare, constant, digest, frames, inspect, read, relocations, slots

HERE = Path(__file__).resolve().parent
ANY, MAP, SEQ, KEY, CONTENT = 0x2631fc0, 0x21e0cf0, 0x21e2490, 0x26ec710, 0x2631b90
MODES = ('value', 'reader', 'plain', 'combined')
PRIMARY = [MAP, SEQ, KEY, CONTENT, ANY]
LOC = {0x6437760:('read.rs',570,9), 0x6437990:('de.rs',1434,17), 0x64379a8:('de.rs',1445,17)}


def extract(build, mode):
    folder = Path('work/content-path-115', build, mode)
    with ExitStack() as stack:
        funcs = {}
        for path in sorted(folder.glob('*.rcgu.o')):
            obj = ELFFile(stack.enter_context(path.open('rb')))
            for sym in obj.get_section_by_name('.symtab').iter_symbols():
                if sym['st_info']['type']=='STT_FUNC' and sym['st_size']:
                    funcs.setdefault(sym.name,[]).append((obj,sym))

        def select(part, method):
            key, = [n for n in funcs if part in n and method+'17h' in n]
            return key

        def record(name, a, parent=None):
            pairs = funcs[name.removeprefix(".text.")]
            if len(pairs)>1:
                assert parent is not None
                if name.startswith(".text."):
                    pairs = [p for p in pairs if p[0] is parent]
                else:
                    pairs = [p for p in pairs if p[1]["st_info"]["bind"]=="STB_GLOBAL"]
            (obj, sym), = pairs
            body, row = inspect(obj, sym, a)
            if row.get('relocation_qualified') and a in (ANY, CONTENT):
                for r in row['relocations']:
                    va = int(r['destination'],16)
                    label = r['symbol']
                    if va in LOC:
                        file, line, col = LOC[va]
                        _,n,l,c = struct.unpack('<QQII',constant(obj,label))
                        ref, = relocations(obj,label)
                        assert ref['kind']==1 and ref['offset']==0
                        i = ref['addend']
                        path = constant(obj,ref['symbol'])[i:i+n].decode()
                        assert (l,c)==(line,col) and path.endswith('serde_json-1.0.152/src/'+file)
                        row.setdefault('locations',{})[hex(va)] = [path,l,c]
                    if label.startswith('.rodata.'):
                        table = list(relocations(obj,label))
                        assert all(x['symbol']=='.text.'+sym.name and x['kind']==2 and x['offset']==4*j
                                   for j,x in enumerate(table))
                        row['jump_offsets'] = [x['addend']-x['offset'] for x in table]
            return body, dict(row, variant=mode)

        def via(pair, pos, addr):
            r, = [r for r in pair[1]['relocations'] if r['offset']==pos]
            return record(r['symbol'],addr)

        reader = record(select('serde_path_to_error..de..Deserializer','deserialize_any'),ANY)
        if mode=='combined':
            return [reader]
        mapping = record(select('ContentVisitor','visit_map'),MAP)
        sequence = record(select('ContentVisitor','visit_seq'),SEQ)
        if mode=='plain':
            return [mapping,sequence,via(mapping,163,KEY),reader]
        if mode=='value':
            key = via(mapping,163,KEY)
            roots = [mapping,sequence,key,via(key,178,CONTENT)]
        else:
            roots = [reader]
        # Follow actual local ELF function references. Section symbols are local to one object.
        selected = {p[1]['start']:p for p in roots}
        for _, row in roots:
            for r in row['relocations']:
                addr = int(r.get('relative',r['destination']),16)
                name = r['symbol'].removeprefix('.text.')
                if addr not in frames or name not in funcs:
                    continue
                if addr not in selected:
                    selected[addr] = record(r["symbol"],addr,funcs[row["symbol"]][0][0])
                assert selected[addr][1]['symbol']==name
        for start, pos, dest in [(0x26ec830,121,0x1de45a0),(0x1de45a0,72,0x26fc5c0)]:
            if start in selected:
                selected[dest] = via(selected[start],pos,dest)
        if mode=='reader':
            selected[0x26fc5c0] = record(select('TrackedSeed','deserialize'),0x26fc5c0)
        else:
            assert via(selected[0x26fc5c0],143,ANY)==reader
            selected[ANY] = reader
        return list(selected.values())


def rebuild():
    pairs = []
    for mode in MODES:
        first = extract('a',mode)
        assert first == extract('b',mode)
        pairs.extend(first)
    data, rows = bytearray(), []
    for body,row in pairs:
        rows.append(dict(row,source_offset=len(data)))
        data.extend(body)
    return bytes(data),dict(target_sha256=SHA,bodies_sha256=digest(data),records=rows)


def verify(data,doc):
    assert doc['target_sha256']==SHA and doc['bodies_sha256']==digest(data)
    off, groups = 0, {m:{} for m in MODES}
    for row in doc['records']:
        mode, a = row['variant'], row['start']
        assert a not in groups[mode]
        groups[mode][a] = row
        assert row['source_offset']==off and row['frame']==frames[a] and row['end']==frames[a]['end']
        code = data[off:off+row['source_length']]
        target = read(a,row['end']-a,'.text')
        assert digest(code)==row['source_body_sha256'] and digest(target)==row['target_body_sha256']
        off += len(code)
        if len(code)!=len(target):
            assert row['extent_mismatch']
            print(mode,hex(a),len(code),'vs',len(target))
            continue
        refs = row['relocations']
        fields = [{k:r[k] for k in ('symbol','offset','kind','addend')} for r in refs]
        assert bindings(a,target,fields)==refs
        assert all(row[k]==v for k,v in compare(code,target,fields).items())
        if not row['relocation_qualified']:
            print(mode,hex(a),'fixed differences',len(row['non_relocation_difference_offsets']))
            continue
        for shift in (-1,1):
            assert not compare(code,read(a+shift,len(code)),fields)['relocation_qualified']
        for j in range(len(fields)):
            assert not compare(code,target,fields[:j]+fields[j+1:])['relocation_qualified']
        assert not compare(bytes([code[0]^1])+code[1:],target,fields)['relocation_qualified']
        fde = frames[a]['fde']
        raw = read(fde,int.from_bytes(read(fde,4),'little')+4,'.eh_frame')
        assert raw[17+raw[16]:].hex()==row['target_cfi']
        assert bytes.fromhex(row['object_cfi']).rstrip(b'\0')==bytes.fromhex(row['target_cfi']).rstrip(b'\0')
        if row['lsda']:
            assert read(frames[a]['lsda'],len(row['lsda'])//2).hex()==row['lsda']
        if a in (ANY,CONTENT):
            for key in (LOC if a==ANY else [0x6437760]):
                path,line,col = row['locations'][hex(key)]
                file,l,c = LOC[key]
                _,n,tl,tc = struct.unpack('<QQII',read(key,24))
                assert (line,col)==(tl,tc)==(l,c)
                assert path.endswith('serde_json-1.0.152/src/'+file)
                assert read(slots[key],n).endswith(('z_vendor/serde_json/src/'+file).encode())
        if a==ANY:
            tab = 0x5f2688
            assert refs[3]['destination']==hex(tab)
            jumps = row['jump_offsets']
            assert jumps and all(0<=i<len(target) for i in jumps)
            assert jumps==[tab+i-a for i, in struct.iter_unpack('<i',read(tab,len(jumps)*4))]
        print(mode,hex(a),row['raw_equal_bytes'],len(code),row['non_relocation_bytes'],
              len(refs),len(row['lsda'])//2,len(row.get('jump_offsets',[])))
    assert off==len(data)
    for mode in ('value','reader'):
        group = groups[mode]
        for a in ([ANY] if mode=='reader' else PRIMARY[:4]):
            assert group[a]['relocation_qualified']
            for r in group[a]['relocations']:
                dest = int(r.get('relative',r['destination']),16)
                if dest in group:
                    assert r['symbol'].removeprefix('.text.')==group[dest]['symbol']
        for a,pos,dest in [(0x26fc5c0,143,ANY)]+([] if mode=='reader' else [
                (SEQ,126,0x26ec830),(0x26ec830,121,0x1de45a0),(0x1de45a0,72,0x26fc5c0),
                (MAP,329,0x1dbdb50),(0x1dbdb50,173,0x26fc5c0),(MAP,163,KEY),(KEY,178,CONTENT)]):
            r, = [r for r in group[a]['relocations'] if r['offset']==pos]
            assert int(r['destination'],16)==dest and r['symbol'].removeprefix('.text.')==group[dest]['symbol']
    assert len(groups['reader'][ANY]['jump_offsets'])==33
    for mode, missed in [('value',{ANY,0x26ae8e0}),
                         ('reader',{MAP,SEQ,0x1d75490,0x1d761f0,0x1d77ad0})]:
        group = groups[mode]
        assert len(group)==(21 if mode=='value' else 17)
        assert {a for a,r in group.items() if not r.get('relocation_qualified')}==missed
    assert groups['plain'][KEY]['source_length']==213 and groups['combined'][ANY]['source_length']==4048


if __name__=='__main__':
    binary, report = HERE/'bodies.bin', HERE/'records.json'
    if sys.argv[1:]==['--replay']:
        verify(binary.read_bytes(),json.loads(report.read_bytes()))
    else:
        data,doc = rebuild()
        verify(data,doc)
        if sys.argv[1:]==['--write']:
            binary.write_bytes(data)
            report.write_text(json.dumps(doc,indent=1)+'\n')
        else:
            assert not sys.argv[1:] and binary.read_bytes()==data and json.loads(report.read_bytes())==doc
