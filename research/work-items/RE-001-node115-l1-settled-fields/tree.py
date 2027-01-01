"""Check both builds of the history harness for the Outcome tree drop called by QuestionSpec."""
from specs import (ROOT, HERE, own, tr, sha, check, save, read, record, refs, section,
                   compare, resolve, data, uw, dest, symbols, json)

DROP = 0x5242f10
WORK = ROOT/'work/l1-history-asset'


def experiment(folder, frames):
    _,_,defs = tr.find(folder)
    (o,s,path), = [entry for k,entries in defs.items()
                   if '8BTreeMap' in k and '4exch7OutcomeNtNtB4_7set_val' in k and '4Drop4drop' in k
                   for entry in entries]
    r = record(DROP,o,s)
    frame = uw.Object(path.read_bytes()).frame(s['st_shndx'],0)
    target = frames.frame(DROP)
    check(not uw.differences(frame,target) and frame['sites']==target['sites'],'unwind')
    r['unwind'] = {k:v.hex() if isinstance(v,bytes) else v for k,v in target.items()}
    t,b = (bytes.fromhex(r[k+'_hex']) for k in ('target','source'))
    detail = {}
    for x,(_,y) in zip(r['relocations'],refs(o,section(o,s)),strict=True):
        i = x['offset']
        v = dest(t,DROP,i)
        check(x['width']==4 and x['addend']==-4 and b[i:i+4]==bytes(4), i)
        if i==716:
            u,z = resolve(o,y,defs)
            (slot,m), = refs(u,section(u,z))
            raw = data(u,z)
            check(x['type']==2 and v==0x64a36e8 and raw==read(v,24) and
                  slot['r_info_type']==1 and not slot['r_offset'] and not slot['r_addend'],'location')
            n = int.from_bytes(raw[8:16],'little')
            ptr = tr.im.relative[v]
            src = data(*resolve(u,m,defs))[:n]
            check(src==read(ptr,n) and src.endswith(b'/library/alloc/src/collections/btree/navigate.rs'),
                  'full path')
            detail[i] = dict(slot=hex(v),pointer=hex(ptr),location=raw.hex(),path_sha256=sha(src))
        else:
            label,got,fn = ('unwrap_failed',0x64df830,0x1680c10) if i==722 else (
                '_rjem_sdallocx',0x64df4a0,0x635de30)
            check(x['type']==9 and label in y.name and v==got and tr.im.relative[v]==fn, i)
            detail[i] = dict(slot=hex(got),function=hex(fn),end=hex(tr.ends[fn]))
        bad = bytearray(t)
        bad[i] ^= 1
        check(dest(bad,DROP,i)!=v and compare(b,bad,r['relocations'])['relocation_qualified'], i)
    check(list(detail)==[51,586,669,709,716,722],'offsets')
    r['bindings'] = detail
    for i in (0,67,428,729):
        bad = bytearray(t)
        bad[i] ^= 1
        check(compare(b,bad,r['relocations'])['non_relocation_difference_offsets']==[i],i)

    visitors = []
    for obj in folder.glob('seqmap_json_visitors-*.alt_state_decode-*.rcgu.o'):
        if obj.read_bytes()[:4]!=b'\x7fELF':
            continue
        elf = tr.ELFFile.load_from_path(str(obj))
        for sym in symbols(elf).iter_symbols():
            if sym['st_size'] and all(k in sym.name for k in (
                    '12QuestionSpecNt','11deserializeNt','9visit_seq','15SeqDeserializer','6Copied')):
                visitors.append((elf,sym))
    (elf,sym), = visitors
    body,rel = tr.extract(elf,sym)
    check(len(body)==1149 and tr.ends[0x483a970]-0x483a970==1258,'different visitor')
    return dict(sha256=own.SHA,drop=r,visitor=dict(symbol=sym.name,source_hex=body.hex(),relocations=rel))


if __name__=='__main__':
    tr.im = own.Image(own.TARGET.read_bytes())
    check(sha(tr.im.data)==own.SHA,'target')
    tr.ends = dict(own.load_fdes(tr.im.data))
    frames = uw.load_target()
    one,two = [(ROOT/(WORK/(k+'.path')).read_text().strip()).resolve() for k in ('first','second')]
    doc = experiment(one/'release/deps',frames)
    check(one!=two and doc==experiment(two/'release/deps',frames),'two builds')
    prior = json.loads((HERE/'QuestionSpec/comparison.json').read_bytes())
    neg = prior['helpers'][hex(DROP)]
    check(neg['target_hex']==doc['drop']['target_hex'] and not neg['relocation_qualified']
          and len(neg['non_relocation_difference_offsets'])==14, '4 CGU negative')
    for visitor,drop,offsets in [(doc['visitor'],doc['drop'],[998,1074]),
                                 (prior['records'][0],neg,[1109,1185])]:
        check([x['offset'] for x in visitor['relocations'] if x['symbol']==drop['symbol']]
              ==offsets, 'Outcome tree call sites')
    check(prior['records'][0]['sites'][hex(DROP)]==[1109,1185], 'bound drop')
    print(own.SHA,hex(DROP),'16 CGUs',doc['drop']['raw_equal_bytes'],doc['drop']['equal_non_relocation_bytes'])
    print('4 CGUs unmatched offsets',neg['non_relocation_difference_offsets'])
    print('QuestionSpec 16 CGUs 1149 vs 1258')
    save('tree.json',(json.dumps(doc,indent=2, sort_keys=True)+'\n').encode())
