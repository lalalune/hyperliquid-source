"""RE-001 #3929. Verify five typed visitors and their callers on the copied-byte path."""
from pathlib import Path
import sys
import json

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(Path('research/work-items/RE-001-node115-l1-history-asset').resolve()))
from visitors import (tr, ROOT, own, uw, check, sha, read, record, symbols, dest, refs, section,
                      resolve, data, compare, helper, formatter, bind)

WORK = ROOT/'work/l1-settled-fields'
TOKEN = 0x47dd5e0
ORACLE = 0x4841d00
CASES = {ORACLE: ('ReferenceOracleConfigs',2,0x4b7e420),
         TOKEN: ('TokenSpec',3,0x4b65750),
         0x483a970: ('QuestionSpec',5,0x4b727c0),
         0x4847190: ('SettledQuestionSpec',4,0x4ac7170),
         0x48470b0: ('SettledOutcomeSpec',3,0x4978650)}
TABLES = {0x649aa58: (0x4d9c9e0, "ReferenceOracleConfig"),
          0x649b658: (0x4d9c430, "TokenName"), 0x649ac58: (0x4d9c1b0,'OutcomeSpec'), 0x649b5f8: (0x4d9c1f0, 'Outcome'), 0x649b6b8: (0x4d9c6f0, 'SettledOutcome')}


def save(path, buf):
    if sys.argv[1:] == ['--write']:
        (HERE/path).write_bytes(buf)
    check((HERE/path).read_bytes()==buf, path)
    print(path, sha(buf))


def table(o,y,v,defs):
    ptr, name = TABLES[v]
    u,z = resolve(o,y,defs)
    (r,m), = refs(u,section(u,z))
    check(data(u,z)==read(v,32) and r['r_offset']==24 and r['r_info_type']==1 and
          not r['r_addend'] and tr.im.relative[v+24]==ptr and name in m.name, name)
    return dict(slot=hex(v+24),pointer=hex(ptr),table=read(v,32).hex(),
                method=formatter(*helper(u,m,defs),ptr,defs,('struct ' if name in ('OutcomeSpec','ReferenceOracleConfig') else 'tuple struct ')+name))


def map_format(o,y,defs,control):
    # Start at the actual relocation on the second field. Several distinct
    # L1Map types share a formatter, so a global symbol search is ambiguous.
    u,z = helper(o,y,defs)
    check(all(k in z.name for k in ('L1Map','ReferenceOracleKey','ReferenceOracleConfigChange','visit_u8')),z.name)
    r,slot = refs(u,section(u,z))[0]
    base = dest(read(0x589d410,125),0x589d410,39)
    check(base==0x64b15d0 and r['r_offset']==39 and r['r_info_type']==2 and r['r_addend']==-4,'map table')
    g,j = resolve(u,slot,defs)
    (rel,method), = refs(g,section(g,j))
    va = tr.im.relative[base+24]
    check(va==0x5941c70 and data(g,j)==read(base,32) and rel['r_offset']==24 and
          rel['r_info_type']==1 and not rel['r_addend'] and '8Expected3fmt' in method.name,'map method')
    obj,sym = helper(g,method,defs)
    text = 'a map or a sequence of tuples'
    if control:
        code,mask = tr.extract(obj,sym)
        (field,lit), = refs(obj,section(obj,sym))
        target = read(va,tr.ends[va]-va)
        stats = compare(code,target,mask)
        check(stats['non_relocation_difference_offsets']==[19] and code[19]==5 and target[19]==29 and
              field['r_offset']==14 and data(*resolve(obj,lit,defs))==b'a map' and
              read(dest(target,va,14),29)==text.encode(),'short map control')
        result = dict(symbol=sym.name,source_hex=code.hex(),target_hex=target.hex(),relocations=mask,
                      source_literal='a map',target_literal=text,**stats)
    else:
        result = formatter(obj,sym,va,defs,text)
    return dict(table=hex(base),slot=hex(base+24),pointer=hex(va),method=result)


def run(folder, cases, control=False):
    (_, _, _), _, defs = tr.find(folder)
    visitors, parents = {}, {}
    for path in folder.glob('seqmap_json_visitors-*.rcgu.o'):
        buf = path.read_bytes()
        if not buf.startswith(b'\x7fELF') or b'___Visitor' not in buf:
            continue
        o = tr.ELFFile.load_from_path(str(path))
        for sym in symbols(o).iter_symbols():
            if not sym['st_size']:
                continue
            if '9any_innerNtNv' in sym.name and '13ReadRefReader' in sym.name:
                for a, (ty,_,_) in cases.items():
                    if str(len(ty))+ty+'Nt' in sym.name and '11deserialize9___Visitor' in sym.name:
                        check(a not in parents, ty)
                        parents[a] = (o,sym,path)
            if '9visit_seq' not in sym.name or '15SeqDeserializer' not in sym.name:
                continue
            for a, (ty,_,_) in cases.items():
                if str(len(ty))+ty+'Nt' in sym.name and '11deserializeNt' in sym.name and '6Copied' in sym.name:
                    check(a not in visitors, ty)
                    visitors[a] = (o,sym,path)
    result = {}
    for a,(ty,n,caller) in cases.items():
        o,s,path = visitors[a]
        row = record(a,o,s)
        co,cs,cp = parents[a]
        parent = record(caller,co,cs)
        edge, = [r for r in parent['relocations'] if r['symbol'].removeprefix('.text.') == s.name]
        at = edge['offset']
        code = bytes.fromhex(parent['target_hex'])
        check(edge['type']==4 and edge['addend']==-4 and code[at-1]==0xe8 and
              dest(code,caller,at)==a, ty)
        parent['visitor_operand'] = at
        cfi = uw.Object(cp.read_bytes()).frame(cs['st_shndx'],0)
        target = frames.frame(caller)
        check(not uw.differences(cfi,target) and cfi['sites']==target['sites'], 'caller unwind '+ty)
        parent['unwind'] = {k:v.hex() if isinstance(v,bytes) else v for k,v in target.items()}
        want = frames.frame(a)
        have = uw.Object(path.read_bytes()).frame(s['st_shndx'],0)
        check(not uw.differences(have,want) and have['sites']==want['sites'], ty)
        row['unwind'] = {k:v.hex() if isinstance(v,bytes) else v for k,v in want.items()}
        t,b = (bytes.fromhex(row[k+'_hex']) for k in ('target','source'))
        tr.LITERAL = f'struct {ty} with {n} elements'.encode()
        details, helpers, bindings, sites = {}, {}, {}, {}
        rel = row['relocations']
        for x,(_,y) in zip(rel,refs(o,section(o,s)),strict=True):
            i,k = x['offset'],x['symbol']
            v = dest(t,a,i)
            check(x['width']==4 and x['addend']==-4 and b[i:i+4]==bytes(4)
                  and bindings.setdefault(k,v)==v, k)
            bad = bytearray(t)
            bad[i] ^= 1
            check(compare(b,bad,rel)['relocation_qualified'] and dest(bad,a,i)!=v, i)
            sites.setdefault(hex(v),[]).append(i)
            if hex(v) in details:
                continue
            if v == 0x5242f10:
                u,z = helper(o,y,defs)
                check('5alloc11collections5btree' in z.name and '4Drop4drop' in z.name,z.name)
                buf,mask = tr.extract(u,z)
                target = read(v,tr.ends[v]-v)
                check(len(buf)==len(target),'drop size')
                metrics = compare(buf,target,mask)
                check(not metrics['relocation_qualified'],'unmatched drop')
                helpers[hex(v)] = dict(symbol=z.name,source_hex=buf.hex(),target_hex=target.hex(),
                                       relocations=mask,**metrics)
                details[hex(v)] = dict(function=hex(v),end=hex(tr.ends[v]),unmatched=True)
            elif v == 0x6497b48:
                u,z = resolve(o,y,defs)
                (r,m), = refs(u,section(u,z))
                raw = data(u,z)
                pool = data(*resolve(u,m,defs))
                off = r['r_addend']
                ptr = tr.im.relative[v]
                check(a==TOKEN and raw==read(v,16)==bytes(8)+(32).to_bytes(8,'little')
                      and r['r_info_type']==1 and not r['r_offset'] and off==448 and
                      pool[off:off+32]==read(ptr,32)==tr.LITERAL and
                      pool[:32]!=tr.LITERAL, 'TokenSpec string pool')
                details[hex(v)] = dict(slot=hex(v),pointer=hex(ptr),source=raw.hex(),
                                       pool_addend=off,zero_addend=pool[:32].decode(),
                                       context=tr.LITERAL.decode())
            elif v in TABLES:
                details[hex(v)] = table(o,y,v,defs)
                opposite = 0x649b6b8 if v==0x649b5f8 else 0x649b5f8
                bad = bytearray(t)
                bad[i:i+4] = (opposite-a-i-4).to_bytes(4,'little',signed=True)
                check(compare(b,bad,rel)['relocation_qualified'] and
                      tr.im.relative[dest(bad,a,i)+24]!=TABLES[v][0], 'swapped table')
            else:
                details[hex(v)] = bind(o,y,v,x['type'],k,defs,helpers)
                if v==0x589d410:
                    check(a==ORACLE and i==578,'map helper')
                    helpers[hex(v)]['expected'] = map_format(o,y,defs,control)
        check(len(details)==len(bindings) and sum('context' in x for x in details.values())==1,ty)
        check(set(bindings.values()) & TABLES.keys() ==
              {'ReferenceOracleConfigs':{0x649aa58},'TokenSpec':{0x649b658},'QuestionSpec':{0x649b5f8},
               'SettledQuestionSpec':{0x649b6b8},'SettledOutcomeSpec':{0x649ac58}}[ty],ty)
        for i in (0,1,len(b)-5):
            bad = bytearray(t)
            bad[i] ^= 1
            check(compare(b,bad,rel)['non_relocation_difference_offsets']==[i],i)
        row.update(source_offset=0,sites=sites,destinations=details)
        result[ty] = dict(sha256=own.SHA,records=[row],helpers=helpers,caller=parent)
    return result


if __name__ == '__main__':
    tr.im = own.Image(own.TARGET.read_bytes())
    check(sha(tr.im.data)==own.SHA,'target')
    tr.ends = dict(own.load_fdes(tr.im.data))
    frames = uw.load_target()
    doc = {}
    negative = ROOT/'work/l1-reference-configs'
    pair = [(ROOT/(negative/(k+'.path')).read_text().strip()).resolve() for k in ('first','second')]
    trials = [run(folder/'release/deps',{ORACLE:CASES[ORACLE]},True)['ReferenceOracleConfigs'] for folder in pair]
    check(pair[0]!=pair[1] and trials[0]==trials[1],'map control builds')
    check('expected' in trials[0]['helpers']['0x589d410'],'map control')
    save('short-map.json',(json.dumps(trials[0],indent=2, sort_keys=True)+'\n').encode())
    for work, selected in [(WORK,CASES.keys()-{TOKEN,ORACLE}),
                           (ROOT/'work/l1-token-fields',{TOKEN}),
                           (ROOT/'work/l1-reference-expected',{ORACLE})]:
        cases = {a:v for a,v in CASES.items() if a in selected}
        first, second = [(ROOT/(work/(k+'.path')).read_text().strip()).resolve() for k in ('first','second')]
        result = run(first/'release/deps',cases)
        check(first!=second and result==run(second/'release/deps',cases),'rebuild')
        doc.update(result)
    print(own.SHA, 'two builds agree per configuration, five swapped tables rejected')
    for ty,d in doc.items():
        c = d['caller']
        print('caller',hex(c['start']),c['bytes'],c['raw_equal_bytes'],c['non_relocation_bytes'],
              c['visitor_operand'],len(c['unwind']['sites'] or []))
        r, = d['records']
        print(ty,hex(r['start']),hex(r['end']),r['bytes'],r['raw_equal_bytes'],
              r['non_relocation_bytes'],len(r['relocations']),len(r['unwind']['sites'] or []),len(d['helpers']))
        save(ty+'/comparison.json',(json.dumps(d,indent=2, sort_keys=True)+'\n').encode())
        save(ty+'/bodies.bin',bytes.fromhex(r['source_hex']))
