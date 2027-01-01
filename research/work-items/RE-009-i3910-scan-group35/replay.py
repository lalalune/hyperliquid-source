"""Check 44 full incoming records, 43 retained profiles, the duplicate and negative controls."""
from collections import Counter
from copy import deepcopy
from pathlib import Path
import csv, json, lzma, struct, sys
from compare import packet, incoming, compare, integration, refs, verify, index, NODE
from capture import ARCHIVE, digest, hits, uc, linked

ELF='e4ac4eda007248ae18855a33095e2bed1cc8b2e2b0bd78f6160e635858bad67d'
MARKER='0x1696b10'
FIND=['0x25d3f20','0x59ffa30']
DISPLAY=['0x25eb3b0','0x44dbed0','0x5a2edc0']
BAD={('0x1560e30',0xd1),('0x1570bf0',0xb9)}

def restore(src):
    result=src.copy()
    for k in ('cie','cfa','lsda'):
        if result[k] is not None:
            result[k]=bytes.fromhex(result[k])
    return result

def retained(target, row, record):
    s=row['start']
    n=row['bytes']
    pc=int(record['start'],16)
    assert record['symbols'] and all(refs.plain(k)==row['symbol'] for k in record['symbols'])
    mask=[(f['offset'],4) for f in row['fields']]
    want=target.elf.body(int(s,16),n)
    # Reconstruct only for checksum verification; no target placement is proposed.
    live=bytearray(refs.raw_equal.closure.masked(want,mask))
    assert digest(live)==row['sha256']
    for f,op,e in zip(row['fields'],record['fields'],record['edges'],strict=True):
        at=f['offset']
        assert at==e['at']
        raw=bytes.fromhex(op)
        disp,=struct.unpack('<i',raw)
        live[at:at+4]=raw
        assert int(e['slot'],16)==pc+at+4+disp-f['delta']
        ref=f['compiled']
        if 'failure' in e:
            assert (s,at) in BAD and f['class']=='other' and 'RawMutex9lock_slow' in e['failure']
        elif 'location' in ref:
            assert e['location']==ref['location']
        elif 'cell' in ref:
            assert e['section'] in ('.data','.bss') and f['class']=='cell'
        elif 'function' in ref or 'undefined' in ref:
            assert e['symbol']==ref.get('function',ref.get('undefined'))
            if 'function' in ref:
                assert ref['sha256']==e['referent']
        elif 'data' in ref:
            assert [p[0] for p in e['pointers']]==ref['pointers']
        else:
            raise ValueError('unclassified field')
    assert digest(live)==record['digest']
    frame=target.elf.frame(int(s,16))
    assert uc.cause(restore(record['frame']),restore(linked.frame(frame)))==record['unwind'],s

def validate(rows,data,target):
    assert data['node']==NODE and set(data['archive'])==set(ARCHIVE)
    with (integration/'edges.tsv').open() as f:
        ext=list(csv.reader(f,delimiter='\t', strict=True))
    for k,n in ARCHIVE.items():
        expected=[int(x[3],16)-int(k,16) for x in ext if x[1]==k]
        assert data['archive'][k]==dict(size=n,offsets=expected,hits=[])
    objects=data['objects']
    profiles=data['profiles']
    selected=index(rows)
    assert set(selected)==set(profiles)
    assert [k for k,v in profiles.items() if not v]==[MARKER]
    assert {k for k,v in profiles.items() if len(v)>1}==set(DISPLAY)
    assert set(data['other_symbols'])=={'0x1501290'}
    assert '6others' in data['other_symbols']['0x1501290'][0][1][0]
    assert len(objects)==2
    for symbol,meta in objects.items():
        if meta['matches']==[MARKER]:
            assert len(meta['removed'])==1 and symbol in meta['removed'][0]
            assert meta['fields']==6 and meta['size']==128
        else:
            assert meta['matches']==FIND and not meta['removed'] and '.gossip_db-' in meta['file']
            assert meta['fields']==102 and meta['size']==3467
            assert symbol in profiles[FIND[0]][0]['symbols']
        for k in meta['matches']:
            assert meta['code_sha256']==selected[k]['sha256']
    assert profiles[FIND[0]]==profiles[FIND[1]]
    assert profiles[DISPLAY[0]]==profiles[DISPLAY[1]]==profiles[DISPLAY[2]]
    assert len({p['start'] for v in profiles.values() for p in v})==42
    assert len({p['start'] for p in profiles[DISPLAY[0]]})==3
    linked=Counter()
    unwind=Counter()
    failures=set()
    internal=[]
    caller={}
    for k,items in profiles.items():
        if not items:
            continue
        r=selected[k]
        for v in items:
            retained(target,r,v)
        linked['targets']+=1
        linked['bytes']+=r['bytes']
        linked['fields']+=len(r['fields'])
        unwind[items[0]['unwind']]+=1
        caller[k]={}
        for f,edge in zip(r['fields'],items[0]['edges'],strict=True):
            caller[k][f['offset']]=int(edge['dst'],16)
            if 'failure' in edge:
                failures.add((k,edge['at']))
            if f['to'] in selected:
                assert edge['dst'] in [p['start'] for p in profiles[f['to']]]
                internal.append((k,f['offset'],f['to'],edge['dst']))
    assert (linked['targets'],linked['bytes'],linked['fields'])==(43,32621,1133)
    assert failures==BAD and len(internal)==89
    directories=profiles['0x1501290'][0]['start']
    assert [(k,o,v) for k,o,to,v in internal if to=='0x1501290']==[
        (FIND[0],0x93,directories),('0x4468e30',0x80,directories),(FIND[1],0x93,directories)]
    writable=Counter((e['section'],e.get('size')) for items in profiles.values()
                     for body in items[:1] for e in body['edges'] if 'section' in e)
    assert writable=={('.data',222):75,('.data',814):3,('.bss',None):16}
    assert unwind==Counter({'equal':36,'padding':5,'call-site-ranges':2})
    assert {k for k,v in profiles.items() if v and v[0]['unwind']=='call-site-ranges'}=={'0x15612a0','0x1561530'}
    fmt=[(dest,src) for k,o,dest,src in internal if k in FIND and o==0x39]
    assert [a for a,_ in fmt]==[DISPLAY[0],DISPLAY[2]] and fmt[0][1]==fmt[1][1]
    assert caller['0x44681e0'][0x1bf]==caller['0x4468e30'][0x23]!=int(fmt[0][1],16)
    hub=caller['0x1692ca0']
    assert hub[0x1e9]==caller['0x44681e0'][0x337]
    assert [hub[o]-hub[0x24a] for o in (0x24a,0x2cf,0x276,0x243)]==[0,24,48,160]
    n={f['offset']:int(f['to'],16) for f in selected['0x1692ca0']['fields'] if f['to'].startswith('0x')}
    assert [n[o]-n[0x24a] for o in (0x24a,0x2cf,0x276,0x243)]==[0,24,48,72]
    save=next(e for e in profiles['0x44681e0'][0]['edges'] if e['at']==0x5b0)
    assert save['bytes']==993 and target.elf.fdes[0x422f320]['end']==0x422f320+834
    return dict(retained=linked['targets'],distinct=42,bytes=linked['bytes'],fields=linked['fields'],
                nonfield=linked['bytes']-4*linked['fields'],internal=len(internal),unwind=dict(unwind))

def refuses(fn):
    try:
        fn()
    except (AssertionError,ValueError,SystemExit):
        return
    raise AssertionError('bad record accepted')

def main():
    target=refs.Target()
    rows=incoming()
    result=compare(rows,target)
    assert result==json.loads((packet/'comparison.json').read_bytes())
    path=Path(sys.argv[1]) if len(sys.argv)>1 else packet/'live.json.xz'
    data=json.loads(lzma.decompress(path.read_bytes()))
    if len(sys.argv)==1:
        assert digest(path.read_bytes())=='f5ccd8fe046878c2abb4ba3e78b0cf9fec4ca9f23beb65418aa9157b7f281293'
        assert data['image']==ELF and ELF in (packet/'build.log').read_text()
    print('capture SHA-256',digest(path.read_bytes()))
    print('live',validate(rows,data,target))
    count=0
    for key in result['source_positions']:
        k,o=key.split('+')
        damaged=deepcopy(index(rows)[k])
        next(f for f in damaged['fields'] if f['offset']==int(o,16))['compiled']['location'][2]+=1
        refuses(lambda:verify.check(target,damaged))
        count+=1
    for modify in (lambda a:a['profiles'][MARKER].append(a['profiles'][FIND[0]][0]),
                   lambda a:a['profiles'][FIND[1]][0].update(start='0x222222'),
                   lambda a:a['profiles']['0x44681e0'][0]['fields'].__setitem__(0,'00000001'),
                   lambda a:a['profiles']['0x4468e30'][0].update(unwind='padding'),
                   lambda a:a['archive']['0x231bc30'].update(hits=['0x10']),
                   lambda a:a['profiles']['0x1692ca0'][0]['edges'][0].update(slot='0x100')):
        bad=deepcopy(data)
        modify(bad)
        refuses(lambda:validate(rows,bad,target))
        count+=1
    # Positive scan witness and a negative non-field flip.
    one=index(rows)[MARKER]
    code=target.elf.body(int(MARKER,16),one['bytes'])
    mask=[(x['offset'],4) for x in one['fields']]
    assert list(hits(b'\xcc'+code+b'\xcc',0x100,code,mask))==[0x101]
    assert not list(hits(bytes([code[0]^1])+code[1:],0,code,mask))
    print('PASS',count+1,'negative controls')
if __name__=='__main__':
    main()
