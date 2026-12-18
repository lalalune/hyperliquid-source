"""Compare two Serde byte readers in both copies of the parent and check their visitors."""
from contextlib import ExitStack
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

sys.path.insert(0,'research/work-items/RE-002-h2-client-eos')
from poll import SHA, bindings, compare, digest, frames, read, relocations, slots, text

HERE = Path(__file__).resolve().parent
PLAN = [
    (0x233dfb0,0x185f330,0x185fc51,0x291ede0,0x292c7b0,'Bridge2','copied'),
    (0x2340540,0x185f330,0x1862428,0x2c68a00,0x2c7d350,'ExchangeMisc','copied'),
    (0x3b6c9e0,0x2fe66b0,0x2fe97a8,0x3c2e2c0,0x3c4d030,'ExchangeMisc','cloned'),
    (0x3b703a0,0x2fe66b0,0x2fe6fd1,0x44d2ad0,0x44dc450,'Bridge2','cloned'),
]
CS = Cs(CS_ARCH_X86, CS_MODE_64)


def body(a):
    return read(a,frames[a]['end']-a,'.text')


def data(elf, label):
    sec = elf.get_section_by_name(label)
    if sec is None:
        sym, = elf.get_section_by_name('.symtab').get_symbol_by_name(label)
        sec = elf.get_section(sym['st_shndx'])
    return sec


def function(elf, name, address):
    symbol, = [s for s in elf.get_section_by_name('.symtab').iter_symbols()
               if s['st_size'] and elf.get_section(s['st_shndx']).name == name
               and s['st_info']['type']=='STT_FUNC']
    section, code, refs = text(elf,symbol)
    assert frames[address]['lsda'] is None
    ref, = [r for r in relocations(elf,'.eh_frame') if r['symbol']==section]
    p = ref['offset']
    eh = elf.get_section_by_name('.eh_frame').data()
    assert struct.unpack_from('<IB',eh,p+4) == (len(code),0)
    cfi = eh[p+9:p-4+struct.unpack_from('<I',eh,p-8)[0]]
    return dict(start=address, symbol=symbol.name, section=name, code=code.hex(),
                relocations=refs, cfi=cfi.hex())


def extract(run, mode):
    with ExitStack() as stack:
        funcs, custom, constants, display = {}, [], {}, {}
        paths = Path('work/seq-115',run+'-'+mode,'out/release/deps')
        for path in sorted(paths.glob('content-*.rcgu.o')):
            if path.read_bytes()[:4]!=b'\x7fELF':
                continue
            elf = ELFFile(stack.enter_context(path.open('rb')))
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                if sym['st_size'] and sym['st_info']['type']=='STT_OBJECT':
                    constants[sym.name]=elf
                if not sym['st_size'] or sym['st_info']['type']!='STT_FUNC':
                    continue
                if '3fmt17h' in sym.name:
                    display[sym.name] = (elf,elf.get_section(sym['st_shndx']).name)
                if 'rmp_serde..decode..Error' in sym.name and '6custom17h' in sym.name:
                    custom.append((elf,sym))
                if 'next_element_seed' in sym.name and sym['st_size']==177:
                    sec, code, refs = text(elf,sym)
                    label = refs[0]['symbol']
                    key = 'Bridge2' if 'BridgeVisitor' in label else 'ExchangeMisc'
                    assert key not in funcs and 'Visitor' in label
                    funcs[key] = (elf,sec)
        result = []
        for a,parent,call,v,fmt,key,iterator in PLAN:
            if iterator != ('copied' if mode in ('negative','previous') else mode):
                continue
            elf, sec = funcs[key]
            seed = function(elf,sec,a)
            child = function(elf,seed['relocations'][0]['symbol'],v)
            loc = data(elf,seed['relocations'][2]['symbol']).data()
            vt = data(elf,child['relocations'][0]['symbol'])
            method, = relocations(elf,vt.name)
            expected = function(elf,method['symbol'],fmt)
            name = expected['relocations'][0]['symbol']
            label = data(constants.get(name,elf),name).data()
            item = dict(seed, visitor=child, location=loc.hex(), vtable=vt.data().hex(),
                        method=method, formatter=expected, literal=label.hex(), variant=mode)
            if mode!='negative':
                (obj,sym), = [pair for pair in custom if pair[1].name==child['relocations'][-1]['symbol']]
                for pos, address in [(1,0x5c4f380),(2,0x2d49fb0 if iterator=='copied' else 0x452a050)]:
                    symbol = child['relocations'][pos]['symbol']
                    item['fmt'+str(pos)] = function(*display[symbol],address)
                key_name = child['relocations'][3]['symbol']
                obj2 = constants.get(key_name,elf)
                lit, = obj2.get_section_by_name('.symtab').get_symbol_by_name(key_name)
                start = lit['st_value']
                item['error_text'] = data(obj2,key_name).data()[start:start+lit['st_size']].hex()
                item['custom'] = function(obj,obj.get_section(sym['st_shndx']).name,
                                          0x18be120 if iterator=='copied' else 0x3046740)
            result.append(item)
        return result


def check(x):
    a, b, refs = x['start'],bytes.fromhex(x['code']),x['relocations']
    result = compare(b,body(a),refs)
    assert result['relocation_qualified']
    assert all(b[r['offset']:r['offset']+4]==bytes(4) for r in refs)
    f = frames[a]['fde']
    raw = read(f,int.from_bytes(read(f,4),'little')+4,'.eh_frame')
    assert raw[16]==0 and raw[17:].rstrip(b'\0') == bytes.fromhex(x['cfi']).rstrip(b'\0')
    assert frames[a]['lsda'] is None
    return [int(e['destination'],16) for e in bindings(a,body(a),refs)]


def verify(w, plan, code):
    a,parent,call,v,fmt,key,iterator = plan
    negative = w['variant']=='negative'
    assert w['start']==a and w['end']==a+177 and len(code)==177
    assert w['variant']==iterator or (w['variant'] in ('negative','previous') and iterator=='copied')
    assert w['target_body_sha256']==digest(body(a)) and w['source_body_sha256']==digest(code)
    assert w['frame']==frames[a] and w['parent']==parent and w['call']==call
    ins, = [i for i in CS.disasm(body(parent),parent) if i.address==call]
    assert ins.mnemonic=='call' and ins.op_str==hex(a)
    refs = w['relocations']
    assert [r['offset'] for r in refs]==[79,145,167,173]
    assert [r['kind'] for r in refs]==[4,9,2,9]
    dest,copy,loc,panic = check(dict(w,code=code.hex()))
    assert dest==v and (copy,panic)==(0x64df508,0x64df520) and slots[panic]==0x1681da0
    assert refs[1]['symbol']=='memcpy' and 'add_overflow' in refs[-1]['symbol']
    assert read(loc+16,8)==bytes.fromhex(w['location'])[16:]==struct.pack('<II',1096,17)
    assert read(slots[loc],64).endswith(b'serde_core/src/de/value.rs')
    stats = compare(code,body(a),refs)
    assert all(w[k]==val for k,val in stats.items()) and stats['equal_non_relocation_bytes']==161
    assert not compare(code,body(a),refs[1:])['relocation_qualified']
    for bad in (read(a+1,177),bytes([body(a)[0]^1])+body(a)[1:],body(PLAN[1 if key=='Bridge2' else 0][0])):
        assert not compare(code,bad,refs)['relocation_qualified']
    child = w['visitor']
    assert refs[0]['symbol']==child['section'] and child['start']==v
    assert ('BridgeVisitor' if key=='Bridge2' else 'ExchangeVisitor') in child['symbol']
    assert int.from_bytes(code[136:140],'little')==(488 if key=='Bridge2' else 248)
    if negative:
        assert len(bytes.fromhex(child['code']))==122 and len(body(v))==125
        return
    vt,unexpected,display,literal,custom = check(child)
    assert slots[unexpected]==0x5c4f380
    for pos, address in [(1,slots[unexpected]), (2,display)]:
        method = w['fmt'+str(pos)]
        assert method['start']==address and method['symbol']==child['relocations'][pos]['symbol']
        check(method)
    assert display==(0x2d49fb0 if iterator=='copied' else 0x452a050)
    assert custom==w['custom']['start'] and child['relocations'][-1]['symbol']==w['custom']['symbol']
    assert check(w['custom'])==[0x64df6e8,0x64df480,0x64df508,0x64df498]
    msg = bytes.fromhex(w['error_text'])
    assert msg.startswith(b'\x0einvalid type: ') and read(literal,len(msg))==msg
    assert bytes.fromhex(w['vtable'])==read(vt,32)
    assert w['method']==dict(offset=24,kind=1,addend=0,symbol=w['formatter']['section'])
    assert slots[vt+24]==fmt==w['formatter']['start']
    text_va, = check(w['formatter'])
    expected = ('struct '+key).encode()
    assert bytes.fromhex(w['literal'])==read(text_va,len(expected))==expected
    print(hex(a),key,iterator,'raw',stats['raw_equal_bytes'],'fixed',stats['equal_non_relocation_bytes'],
          'visit_u8',hex(v),'vtable',hex(vt),'expected',hex(fmt),'custom',hex(custom))


def build():
    blob, rows = bytearray(), []
    for mode in ('copied','cloned','negative','previous'):
        found = extract('first',mode)
        assert found == extract('second',mode)
        for x in found:
            a=x['start']
            _,parent,site,*_ = next(p for p in PLAN if p[0]==a)
            code = bytes.fromhex(x.pop('code'))
            x.update(end=a+177,frame=frames[a],parent=parent,call=site,source_offset=len(blob),
                     target_body_sha256=digest(body(a)),source_body_sha256=digest(code),
                     **compare(code,body(a),x['relocations']))
            blob.extend(code)
            rows.append(x)
    return bytes(blob),dict(target_sha256=SHA,records=rows,bodies_sha256=digest(blob))


if __name__ == '__main__':
    code, doc = HERE/'bodies.bin', HERE/'records.json'
    assert sys.argv[1:] in ([],['--replay'],['--write'])
    if '--replay' in sys.argv:
        b, report=code.read_bytes(),json.loads(doc.read_bytes())
    else:
        b, report=build()
    assert report['target_sha256']==SHA and report['bodies_sha256']==digest(b)
    assert len(b)==8*177 and len(report['records'])==8
    for i,(row,plan) in enumerate(zip(report['records'],PLAN+PLAN[:2]*2)):
        assert row['source_offset']==177*i and row['variant']==('copied','cloned','negative','previous')[i//2]
        verify(row,plan,b[i*177:(i+1)*177])
    assert b[:354]==b[6*177:]
    assert b[:177]==b[531:708] and b[177:354]==b[354:531] and b[:177]!=b[177:354]
    print('Two distinct seed bodies, four FDEs, two rejected 122-byte visitors')
    if '--write' in sys.argv:
        code.write_bytes(b)
        doc.write_text(json.dumps(report,sort_keys=True,indent=1)+'\n')
    else:
        assert code.read_bytes()==b and json.loads(doc.read_bytes())==report
