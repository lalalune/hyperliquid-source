"""RE-001 #3929. JSON size readers and their shared dependencies, static #115."""
from pathlib import Path
import json
import struct
import sys
import capstone

ROOT = Path('research/work-items')
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT/'RE-001-node115-l1-quantity-json'))
from qty import C, ctx, dest, fs, image, read, sha, v, check_table

# reader, Expected table, error call field, error, formatter, table reference fields
READERS = {
    0x4216900: (0x6482f58, 600, 0x41fac70, 0x4229370, (953,1352,1411)),
    0x4217050: (0x6482df8, 600, 0x41fac70, 0x4229370, (953,1352,1411)),
    0x4217720: (0x6483378, 608, 0x41fbb80, 0x4229970, (951,1350,1409)),
}
COMMON = {0x3ef1b00:'ignore_value', 0x3ef2440:'parse_integer', 0x3ef34a0:'end_map',
          0x3ef3560:'end_seq', 0x3f4cb30:'has_next_element', 0x45a8f80:'invalid_length',
          0x4671240:'fix_position', 0x3ef2dc0:'deserialize_u64'}


def functions(directory):
    paths = sorted((directory/'second/objects').glob('*.o'))
    if not (len(paths) == 16):
        raise AssertionError()
    for path in paths:
        for s,b,r,*_ in C.Obj(path).funcs:
            yield s,b,[(i,t,y,x.name) for i,t,x,y in r]


def error_string(directory, error, key):
    name, = [s for i,t,b,s in error[2] if i==25 and t==2 and b==-4]
    tail = (' for '+key+'Priv when visiting '+('u64' if key=='Szi' else 'i64')).encode()
    template = b'\x0einvalid value '+bytes([192,len(tail)])+tail+b'\0'
    found = []
    for path in (directory/'second/objects').glob('*.o'):
        with path.open('rb') as stream:
            elf = ctx['ELFFile'](stream)
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                if sym.name==name and isinstance(sym['st_shndx'],int):
                    i = sym['st_value']
                    found.append(elf.get_section(sym['st_shndx']).data()[i:i+len(template)])
    if not (found==[template]):
        raise AssertionError()
    return template


def rust(directory):
    funcs = list(functions(directory))
    models = {}
    for name,integer,off,err in [('Sz','u64',908,565),('Szi','i64',839,1540)]:
        group = [x for x in funcs if '3qty' in x[0] and str(len(name))+name+'Nt' in x[0]]
        reader, = [x for x in group if 'StrRead' in x[0] and len(x[1])>1000]
        private = [x for x in funcs if '3qty' in x[0] and name+'Priv' in x[0]]
        fmt, = [x for x in private if 'Expected3fmt' in x[0]]
        error, = [x for x in private if len(x[1])==62 and 'serde_json' in x[0]]
        if not (any(i==err and t==4 and y==-4 and s.split('.llvm.')[0]==error[0].split('.llvm.')[0]
                   for i,t,y,s in reader[2])):
            raise AssertionError()
        suffix = (' for '+name+'Priv').encode()
        template = b'\x03'+integer.encode()+bytes([192,len(suffix)])+suffix+b'\x00'
        check_table(directory,'second',dict(reader=reader,fmt=fmt),template,off)
        models[name] = reader,fmt,error,template,error_string(directory,error,name)
    helpers = {}
    for a,tag in COMMON.items():
        hits = []
        for s,b,r in funcs:
            if tag not in s or len(b)!=fs[a]['end']-a:
                continue
            try:
                ctx['compare'](a,(s,b,r))
            except AssertionError:
                continue
            hits.append((s,b,r))
        if not (len(hits)==1):
            raise AssertionError((hex(a),tag,len(hits)))
        helpers[a] = hits[0]
    return models,helpers


def control(a,record):
    symbol,code,fields = record
    row = ctx['compare'](a,record)
    if not (all(t in (2,4,9) and add==-4 for _,t,add,_ in fields)):
        raise AssertionError()
    row.update(symbol=symbol, code=code.hex(), target=read(a,len(code)).hex(),
               destinations=[[i,dest(a,i),s] for i,_,_,s in fields])
    for bad in (code[1:],code+b'\0',bytes([code[0]^1])+code[1:]):
        try:
            ctx['compare'](a,(symbol,bad,fields))
        except AssertionError:
            continue
        raise AssertionError('accepted altered helper')
    return row


def analyze():
    if not (sha(image.data)==v.TARGET_SHA256):
        raise AssertionError()
    print(v.TARGET_SHA256)
    models,helpers = rust(Path(sys.argv[1]))
    if not ((models,helpers)==rust(Path(sys.argv[2]))):
        raise AssertionError()
    readers = {}
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    md.detail = True
    for a,(tab,off,e,f,refs) in READERS.items():
        signed = a==0x4217720
        key = 'Szi' if signed else 'Sz'
        reader,fmt,error,template,msg = models[key]
        n = fs[a]['end']-a
        if not (fs[a]['section']=='.text' and n==(1727 if signed else 1729)):
            raise AssertionError()
        if not (len(reader[1])==(1686 if signed else 1759) and len(reader[1])!=n):
            raise AssertionError()
        if not (read(a+off-1,1)==b'\xe8' and dest(a,off)==e):
            raise AssertionError()
        if not (all(dest(a,i)==tab for i in refs) and read(tab,24)==struct.pack('<QQQ',0,0,1)):
            raise AssertionError()
        if not (image.relative[tab+24]==f and read(dest(f,37),len(template))==template):
            raise AssertionError()
        if not (read(dest(e,25),len(msg))==msg):
            raise AssertionError()
        # The other type passes the code mask but fails the two data comparisons.
        _,wrong_fmt,wrong_error,wrong_template,wrong_msg = models['Sz' if signed else 'Szi']
        ctx['compare'](f,wrong_fmt)
        ctx['compare'](e,wrong_error)
        if not (read(dest(f,37),len(wrong_template))!=wrong_template):
            raise AssertionError()
        if not (read(dest(e,25),len(wrong_msg))!=wrong_msg):
            raise AssertionError()
        helpers[f],helpers[e] = fmt,error
        body = read(a,n)
        instructions = list(md.disasm(body,a))
        if not (sum(i.size for i in instructions)==n):
            raise AssertionError()
        jt = dest(a,245)
        blocks = [jt+d-a for d in struct.unpack('<33i',read(jt,132))]
        if not (len(set(blocks))==6 and set(blocks)<={i.address-a for i in instructions}):
            raise AssertionError()
        calls = [[i.address-a,i.op_str] for i in instructions if i.mnemonic=='call']
        targets = {op for _,op in calls}
        if not (all(hex(b) in targets for b in COMMON if not signed or b!=0x3ef2dc0)):
            raise AssertionError()
        if not ((hex(0x3fbc6a0) in targets)==signed and (hex(0x3ef2dc0) in targets)!=signed):
            raise AssertionError()
        readers[a] = dict(end=a+n,target=body.hex(),fde=fs[a]['fde'],type=key,
                          model=reader[0],code=reader[1].hex(),fields=reader[2],result='extent',
                          calls=calls,table=tab,dispatch=jt,blocks=blocks,
                          expected=dest(f,37),error=dest(e,25))
        print(hex(a),n,len(reader[1]),len(calls),hex(tab),hex(f),hex(e),hex(jt))
    left,right = list(READERS)[:2]
    if not (readers[left]['blocks']==readers[right]['blocks']):
        raise AssertionError()
    # Only a target-to-target twin test. These are not Rust relocation masks.
    a,b = (bytearray.fromhex(readers[p]['target']) for p in (left,right))
    for i in md.disasm(a,left):
        if i.disp_size==4 and 'rip' in i.op_str:
            j = i.address-left+i.disp_offset
        elif i.mnemonic=='call' and i.imm_size==4:
            j = i.address-left+i.imm_offset
        else:
            continue
        if dest(left,j)!=dest(right,j):
            if not (j in (245,953,1352,1411)):
                raise AssertionError()
        a[j:j+4]=b[j:j+4]=bytes(4)
    if not (a==b):
        raise AssertionError()
    matches = [control(a,r) for a,r in sorted(helpers.items())]
    for m in matches:
        print('helper',hex(m['start']),m['end']-m['start'],m['raw_equal'],len(m['fields']))
    print('helpers',len(matches),sum(m['end']-m['start'] for m in matches),
          sum(m['raw_equal'] for m in matches),sum(len(m['fields']) for m in matches))
    buf = (json.dumps(dict(target=v.TARGET_SHA256,readers=readers,helpers=matches),indent=1)+'\n').encode()
    if '--write' in sys.argv:
        (HERE/'comparison.json').write_bytes(buf)
    if not ((HERE/'comparison.json').read_bytes()==buf):
        raise AssertionError()
    print(sha(buf))


if __name__=='__main__':
    analyze()
