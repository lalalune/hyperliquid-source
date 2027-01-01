"""RE-001 map drop owners. Two alloc drops reached from Result teardown."""
from pathlib import Path
import json
import sys
sys.path.insert(0,'research/work-items/RE-001-node115-bound-fields')
from rebuild import Target, sha, compare, refs, uw, a

HERE = Path(__file__).resolve().parent
assert __debug__ and sys.argv[2:] in ([],['--write'])
t = Target()
assert sha(t.data)==a.SHA
image = uw.Image(t.data)
print('node #115',a.SHA)
FREE, PANIC, RESUME = 0x64df4a0,0x64df4c0,0x63f0a50
assert t.relative[FREE]==0x635de30 and t.relative[PANIC]==0x1680cab
assert a.imports(t)[RESUME]=='_Unwind_Resume'


def model(units):
    result = {}
    for f in sorted((Path(sys.argv[1])/str(units)).glob('tree.tree.*.rcgu.o')):
        e = uw.Object(f.read_bytes())
        for names,sec,pos,n in e.functions():
            for name in names:
                fields = [(k-pos,kind,e.symbol(s),add) for k,(kind,s,add) in sorted(e.relocations(sec).items())
                          if pos<=k<pos+n]
                result[name] = e.body(sec,pos,n)[0],fields,e,sec,pos
    return result


def root(objects):
    name, = [s for s in objects if 'BTreeMap' in s and '4drop17h' in s]
    return name


def check(v, symbol, expected, roles):
    code,fields,elf,sec,pos = objects[symbol]
    native = t.body(v)
    assert len(native)==len(code)
    rows = [dict(offset=k,width=4,kind=kind,addend=add) for k,kind,_,add in fields]
    result = compare(code,native,rows)
    assert result['relocation_qualified'] and not result['raw_equal']
    assert not compare(bytes([code[0]^1])+code[1:],native,rows)['relocation_qualified']
    peers = [x for x,r in t.fdes.items() if r['end']==x+len(code)]
    matches = sorted(x for x in peers if compare(code,t.body(x),rows)['relocation_qualified'])
    assert matches==([0x247b8b0,0x5249c70] if len(code)==372 else [0x2433a10,0x38f3d50,0x51bd5e0])
    operands = refs(t,v,native)
    assert list(operands)==[x[0] for x in fields]
    links = []
    for (k,kind,sym,add),dst in zip(fields,expected,strict=True):
        ins,d = operands[k]
        assert dst==d and add==-4 and code[k:k+4]==bytes(4)
        assert kind==(9 if d in (FREE,PANIC) else 4) and roles[d] in sym
        if d in t.fdes:
            assert symbols.setdefault(d,sym)==sym
        mutant = bytearray(native)
        mutant[k] ^= 1
        assert compare(code,mutant,rows)['relocation_qualified'] and refs(t,v,mutant)[k][1]!=dst
        links.append(dict(site=hex(ins.address),instruction=ins.bytes.hex(),symbol=sym,destination=hex(d)))
    frame,target = elf.frame(sec,pos),image.frame(v)
    assert set(uw.differences(frame,target)) <= {'cfa','personality'}
    assert frame['personality']=='rust_eh_personality' and target['personality']=='0x5cad7b0'
    end = uw.program_end(frame['cfa'])
    assert end==uw.program_end(target['cfa']) and frame['cfa'][:end]==target['cfa'][:end]
    assert not any(frame['cfa'][end:]) and not any(target['cfa'][end:])
    assert 'range' in uw.differences(dict(frame,range=len(code)-1),target)
    print(hex(v),len(code),'raw',result['raw_equal_bytes'],'fixed',result['non_relocation_bytes'],
          'fields',len(rows),'matches',list(map(hex,matches)),'of',len(peers))
    return dict(start=v,end=v+len(native),fde=hex(t.fdes[v]['fde']),target_body_sha256=sha(native),
                source_body_sha256=sha(code),symbol=symbol,comparison=result,relocations=rows,
                bindings=links,frame=target,source_frame=frame)


objects = model(16)
control = model(4)
assert len(control[root(control)][0])==283
code = objects[root(objects)][0]
assert len(code)==372
print('4 CGUs',len(control[root(control)][0]),'vs',len(code))
doc = dict(target_sha256=a.SHA,records=[],prior=[],gaps=[])
for caller,v,it,payload,guard in [
    (0x1890290,0x247b8b0,0x2445e60,0x2309b80,0x2433a10),
    (0x4864aa0,0x5249c70,0x51de1f0,0x5b1d0f0,0x51bd5e0),
]:
    symbols = {}
    ins,d = refs(t,caller,t.body(caller))[0x50]
    assert d==v and ins.address==caller+0x4f and ins.mnemonic=='jmp'
    roles = {FREE:'_rjem_sdallocx',PANIC:'panic_in_cleanup',RESUME:'_Unwind_Resume',
             it:'dying_next',payload:'tree..Payload',guard:'DropGuard'}
    expected = [it,FREE,it,payload,payload,FREE,guard,RESUME,PANIC,PANIC]
    parent = check(v,root(objects),expected,roles)
    parent.update(caller=hex(caller),site=hex(ins.address),jump=ins.bytes.hex(),source_offset=0)
    doc['records'].append(parent)
    child = check(guard,symbols[guard],expected[:6]+[RESUME,PANIC],roles)
    child['source_hex'] = objects[symbols[guard]][0].hex()
    doc['prior'].append(child)
    for dst in (it,payload):
        helper,fields,*_ = objects[symbols[dst]]
        native = t.body(dst)
        gap = dict(start=dst,end=dst+len(native),target_body_sha256=sha(native),
                   source_length=len(helper),source_body_sha256=sha(helper))
        if len(helper)==len(native):
            rows = [dict(offset=k,width=4,kind=kind,addend=add) for k,kind,_,add in fields]
            hr = compare(helper,native,rows)
            assert not hr['relocation_qualified']
            gap.update(comparison=hr,relocations=rows,source_hex=helper.hex())
        doc['gaps'].append(gap)
        print(hex(dst),'helper',len(helper),'target',len(native),'equal fixed',
              gap.get('comparison',{}).get('equal_non_relocation_bytes'))
for file,data in [('bodies.bin',code),('census.json',json.dumps(doc,indent=2,default=bytes.hex, sort_keys=True).encode()+b'\n')]:
    if sys.argv[2:]:
        (HERE/file).write_bytes(data)
    assert (HERE/file).read_bytes()==data
