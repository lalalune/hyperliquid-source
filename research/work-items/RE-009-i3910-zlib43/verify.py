"""Validate tag 2 without loading or running an executable. Use repository root as cwd."""
import argparse
from collections import Counter
from pathlib import Path
import json
import re
import runpy
import struct
import zlib

P = Path(__file__).resolve().parent
WORK = Path('research/work-items')
DB = Path('src/node115-db/vendor')
BLOCK = WORK/'RE-009-i3910-blocks41'
ROCKS = WORK/'RE-002-node115-rocksdb-snappy-source-link'
ZLIB = WORK/'RE-002-node115-zlib-source-link'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
blocks = runpy.run_path(str(BLOCK/'verify.py'))
uc = blocks['unwind']
capstone = blocks['capstone']
sha = blocks['digest']
need = blocks['require']
flip = blocks['flip']


def compiler(image, rows):
    """Place freshly emitted objects using the two existing native source links."""
    doc = json.loads((ZLIB/'linked-comparison.json').read_bytes())
    lib = (ZLIB/'linked-code.bin').read_bytes()
    need(doc['target_sha256']==DIGEST and sha(lib)==doc['text_sha256'],'prior libz match')
    need(doc['input_sha256']=='f0e5c97539d8776688bdd5a76ce94343d039145320c9c27cff0299cd3befbf8a',
         'prior zlib archive')
    rocky = json.loads((ROCKS/'linked-comparison.json').read_bytes())
    compiled = (ROCKS/'linked-code.bin').read_bytes()
    targets = {0x616c010:'UncompressBlockData.bin', 0x616d030:'UncompressSerializedBlock.bin',
               0x6305810:'solo/initializer.bin'}
    result = {}
    fixups = {}
    negative = 0
    extras = {0x61cf670:'StatusC2',0x6305940:'inflate',0x6307c40:'inflateEnd',
              0x6307ce0:'inflateSetDictionary'}
    for a in (*targets,*extras):
        codec = a>=0x6300000
        packet,blob = (doc,lib) if codec else (rocky,compiled)
        r, = [r for r in packet['records'] if r['start']==a]
        fde = image.fdes[a]
        n = fde['end']-a
        if codec:
            need(n==r['length'],'libz FDE')
            name = r['symbol']
            fields = [[k-a,t,s,d,-4] for k,t,s,d in r['fields']]
        else:
            need(fde['fde']==r['fde'] and fde['end']==r['end'],'RocksDB FDE')
            b, = r['builds']
            fields,name = b['fields'],b['symbol']
        linked=blob[r['offset']:r['offset']+n]
        need(sha(linked)==r['sha256'] and linked==image.body(a,n),'linked '+hex(a))
        result[hex(a)] = dict(start=hex(a),length=n,fde=hex(fde['fde']),symbol=name,sha256=sha(linked))
        if a in targets:
            unlinked=(P/targets[a]).read_bytes()
            need(len(unlinked)==n and sha(unlinked)==r['unlinked_sha256'],'fresh object '+hex(a))
            placed=bytearray(unlinked)
            for off,kind,symbol,dst,add in fields:
                need(kind in (2,4,42) and placed[off:off+4]==bytes(4),'unexpected fixup')
                struct.pack_into('<i',placed,off,dst+add-(a+off))
                fixups[a+off]=[symbol,dst,add]
            need(placed==linked,'placed candidate')
            for off,*_ in fields:
                need(flip(placed,off)!=linked,'accepted incorrect placement')
                negative+=1
            result[hex(a)].update(source=targets[a],unlinked_sha256=sha(unlinked),
                                  relocations=len(fields),masks=0)
        else:
            need(extras[a] in name,'callee identity')
        if a not in rows:
            dec = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
            cursor=a
            for pc,l,op,args in dec.disasm_lite(linked,a):
                need(pc==cursor,'instruction gap')
                rows[pc]=(a,linked[pc-a:pc-a+l],(op+' '+args).strip())
                cursor+=l
            need(cursor==a+n,'incomplete decode')
    wrong = (P/'hosted/initializer.bin').read_bytes()
    need(len(wrong)==359 and len(wrong)!=result['0x6305810']['length'],'hosted control')
    need(negative==len(fixups)==71,'reference set')
    return result,fixups


def read_ro(image,a,n):
    sec=image.secs['.rodata']
    delta=a-sec['address']
    need(0<=delta<=sec['size']-n,'rodata range')
    offset=sec['offset']+delta
    return image.data[offset:offset+n]


def link_path(image,insns,dispatch,fixups):
    need(dispatch['names']['2']==['0x4451eb','Zlib'],'RocksDB name')
    tables={}
    for base,want in [(0x97ba60,0x616c5d3),(0x97bb64,0x616c947)]:
        cell=read_ro(image,base+8,4)
        def address(b):
            return base+int.from_bytes(b,'little',signed=True)
        need(address(cell)==want and address(flip(cell,0))!=want,'tag 2 switch')
        tables[hex(base)] = dict(slot=hex(base+8),arm=hex(want))
    expected = {
        0x616c09d:'cmp dword ptr [rbp - 0xf8], 1',0x616c0a9:'ja 0x616c0d0',
        0x616c5df:'lea rax, [rax + rax*4]',0x616c5f2:'cmova rax, rdx',
        0x616c970:'jns 0x616cd40',0x616c98e:'call 0x61bd4f0',0x616c9b1:'je 0x616cad3',
        0x616c9be:'jmp 0x616c5fc',0x616cd56:'jmp 0x616c9b7',0x616cae6:'jmp 0x616c42b',
        0x616c5fc:'lea rdi, [rbp - 0xd0]',0x616c603:'xor eax, eax',0x616c605:'mov ecx, 0xe',
        0x616c60a:'mov esi, 0xfffffff2',0x616c60f:'mov r10, rdi',
        0x616c620:'rep stosq qword ptr [rdi], rax',0x616c623:'mov ecx, 0x70',
        0x616c628:'mov rdi, r10',0x616c62b:'call 0x6305810',
        0x630581a:'test rdx, rdx',0x6305823:'cmp byte ptr [rdx], 0x31',
        0x630582c:'cmp ecx, 0x70',0x6305838:'test rdi, rdi',
        0x6305841:'mov rax, qword ptr [rdi + 0x40]',0x6305845:'mov qword ptr [rdi + 0x30], 0',
        0x630584d:'test rax, rax',0x6305850:'je 0x6305930',
        0x6305856:'cmp qword ptr [rdi + 0x48], 0',0x630585b:'je 0x6305930',
        0x6305930:'mov ebp, 0xfffffffe',0x6305935:'jmp 0x63058fb',
        0x63058ff:'mov eax, ebp',0x6305903:'ret',
        0x616c630:'test eax, eax',0x616c632:'jne 0x616c41f',
        0x616c41f:'movzx eax, byte ptr [r13 + 0x10]',0x616c42b:'cmp al, 7',
        0x616c42d:'jne 0x616cf99',0x616cf99:'ja 0x616cfa8',0x616cf9b:'cmp al, 6',
        0x616cf9d:'jne 0x616c33b',0x616c34c:'call 0x5d8b3c0',0x616c368:'mov esi, 2',
        0x616c39b:'call 0x61cf670',0x61cf695:'mov byte ptr [rdi], sil',
        0x61596a8:'call 0x61537c0',0x615976b:'test dl, dl',0x615976d:'je 0x6158fc0',
        0x6158797:'call 0x616d030',0x616d054:'call 0x616c010',
        0x616c643:'jne 0x616c880',0x616c88b:'call 0x6307ce0',
        0x616c69f:'mov esi, 2',0x616ccd5:'mov esi, 2',
        0x616c6a4:'call 0x6305940',0x616ccda:'call 0x6305940',
        0x616cafd:'sub edx, dword ptr [rbp - 0xb0]',0x616cb0a:'call 0x6307c40',
        0x616c6c1:'call 0x6307c40',0x616ccf7:'call 0x6307c40',
    }
    for pc,text in expected.items():
        need(text==insns[pc][2],f'{pc:x} '+insns[pc][2])
    # Signed displacement arithmetic is checked against the compiler-side symbol placements.
    calls={}
    for pc,text in expected.items():
        if text.startswith('call') and insns[pc][0] in (0x616c010,0x616d030):
            name,addr,add = fixups[pc+1]
            need(add==-4 and hex(addr)==text[5:],'source call '+hex(pc))
            calls[hex(pc)]=[name,hex(addr)]
    literals={}
    for at,want in [(0x616c619,b'1.3.1\0'),(0x616c38d,b'Corrupted compressed block contents\0')]:
        _,raw,_=insns[at]
        addr=at+7+int.from_bytes(raw[3:],'little',signed=True)
        need(len(raw)==7 and addr==fixups[at+3][1] and read_ro(image,addr,len(want))==want,
             'literal '+hex(at))
        literals[hex(at)]=[hex(addr),want[:-1].decode()]
    # Assert the entire intervening statement sequence. A shorter zeroing
    # operation or inserted callback store would invalidate this inference.
    def sequence(start,end):
        keys=[]
        while start<end:
            keys.append(start)
            start+=len(insns[start][1])
        need(start==end,'split instruction')
        return keys
    need(sequence(0x616c5fc,0x616c638)==[0x616c5fc,0x616c603,0x616c605,0x616c60a,
        0x616c60f,0x616c612,0x616c619,0x616c620,0x616c623,0x616c628,0x616c62b,
        0x616c630,0x616c632],'stream setup')
    def imm(pc,signed=False):
        return int.from_bytes(insns[pc][1][-4:],'little',signed=signed)
    cleared=8*imm(0x616c605)
    alloc,free=(insns[0x6305841][1][3],insns[0x6305856][1][3])
    need(imm(0x616c60a,True)==-14 and cleared==imm(0x616c623)==112 and
         (alloc,free)==(64,72) and free+8<=cleared,'stream layout')
    need(imm(0x6305930,True)==-2 and imm(0x616c368)==2,'status path')
    excerpts={}
    for tag,lo,hi in [
        ('checksum',0x61596a8,0x61597c4),('handoff',0x615870e,0x615879c),
        ('serialized',0x616d030,0x616d059),('dispatch',0x616c010,0x616c0ec),
        ('legacy',0x616c5d3,0x616c5fc),('current',0x616c947,0x616c9c3),
        ('fast',0x616cd40,0x616cd5b),('fallback',0x61bd4f0,0x61bd53b),
        ('setup',0x616c5fc,0x616c638),('init',0x6305810,0x6305873),
        ('missing',0x6305930,0x6305937),('return',0x63058fb,0x6305904),
        ('prefix_error',0x616cad3,0x616caeb),('init_error',0x616c41f,0x616c433),
        ('tag_test',0x616cf99,0x616cfa8),('status',0x616c33b,0x616c3a0),
        ('store',0x61cf670,0x61cf698),('after_init',0x616c638,0x616c6ec),
        ('dictionary',0x616c880,0x616c89d),('default_allocator',0x616ccac,0x616cd0d),
        ('grow_default',0x616ce5a,0x616cef6),('grow_custom',0x616cb40,0x616cbea),
        ('completed',0x616caf0,0x616cb14),('publish',0x616c1d4,0x616c1ff)]:
        excerpts[tag]=[f'{pc:x} {insns[pc][2]}' for pc in sequence(lo,hi)]
    return dict(dispatch=tables,source_calls=calls,literals=literals,checked_instructions=len(expected),
                stream=dict(zero_bytes=cleared,allocation=alloc,release=free,bits=imm(0x616c60a,True),
                            returned=imm(0x6305930,True),status=imm(0x616c368)),excerpts=excerpts)


def native_inputs(objects):
    lines=(P/'native.log').read_text().splitlines()
    prior=(BLOCK/'native.log').read_text().splitlines()
    names=['reference.cc','native.sh','UncompressBlockData.bin','UncompressSerializedBlock.bin',
           'expected.txt',*[m+'/'+file for m in ('solo','hosted')
                            for file in ('initializer.bin','native.txt','trace.txt')]]
    evidence={}
    for f in names:
        h=sha((P/f).read_bytes())
        need(h+'  '+f in lines,'native output '+f)
        if objects and f not in ('reference.cc','native.sh'):
            need(sha((objects/f).read_bytes())==h,'new build '+f)
        evidence[f]=h
    for f in ('librocksdb.a','libsnappy.a','liblz4.a','libzstd.a','libbz2.a'):
        ref,={line for line in prior if line.endswith('  '+f)}
        need(ref in lines,'archive '+f)
    need(sha((BLOCK/'reference.cc').read_bytes())+'  reference.cc' in lines,'SST producer')
    for row in lines:
        if '  librocksdb-sys-' in row:
            want,name=row.split('  ')
            need(sha((DB/name).read_bytes())==want,'vendor input '+name)
            evidence[name]=want
    for f in ('solo/libz.a','hosted/libz.a'):
        val,=[line.split()[0] for line in lines if line.endswith('  '+f)]
        if objects:
            need(sha((objects/f).read_bytes())==val,'new '+f)
        evidence[f]=val
    need(evidence['solo/libz.a']==json.loads((ZLIB/'linked-comparison.json').read_bytes())['input_sha256']
         and evidence['hosted/libz.a']!=evidence['solo/libz.a'],'libz identities')
    return evidence


def tables():
    rows=[]
    for v,line in enumerate((P/'expected.txt').read_text().splitlines()):
        label,version,tag,frame,footer,plain=line.split()
        need((label,version,tag)==('sst',str(v),'2'),'table label')
        frame,footer,plain=map(bytes.fromhex,(frame,footer,plain))
        need(len(footer)==(53 if v else 48) and frame[-5]==2,'frame')
        need(int.from_bytes(footer[-8:],'little')==
             (0x88e241b785f4cff7 if v else 0xdb4775248b80fb57),'footer')
        if v:
            need(int.from_bytes(footer[-12:-8],'little')==v,'version')
        payload=frame[:-5]
        if v<2:
            initial=min(((len(payload)*5)&~4095)+4096,0xffffffff)
            prefix=0
        else:
            initial=0
            for i,c in enumerate(payload[:5]):
                initial=(initial|((c&127)<<(7*i)))&0xffffffff
                if c<128:
                    prefix=i+1
                    break
            else:
                raise ValueError('unterminated size')
            need(initial==len(plain),'native writer hint')
        # Independent hosted check that the fixtures themselves are valid.
        reader=zlib.decompressobj(-14)
        need(reader.decompress(payload[prefix:])==plain and reader.eof and not reader.unused_data,
             'raw stream')
        rows.append(dict(version=v,payload=len(payload),prefix=prefix,hint=initial,size=len(plain),
                         frame_sha256=sha(frame),plain_sha256=sha(plain)))
    need(len(rows)==6,'fixture count')
    return rows


def native(mode,fixtures):
    solo=mode=='solo'
    observed=(P/mode/'trace.txt').read_text().splitlines()
    unwrapped=(P/mode/'native.txt').read_text().splitlines()
    need([line.split(' init=')[0] for line in observed[:-1]]==unwrapped,'wrapping changed outcomes')
    need(observed[-1]=='verified ABI zero=112 bits=-14 version=1.3.1 initializer='+('-2' if solo else '0'),
         'ABI trace')
    need(observed[0]==f'mode={mode} Zlib_Supported=1 version=1.3.1','codec reports support')
    need(observed[1].startswith('default-index tag=2 '+('Open=2 VerifyChecksum=skipped ' if solo else
                                                       'Open=0 VerifyChecksum=0 ')),'index')
    for i in range(4):
        want='-2' if solo and i!=3 else '0 decoded=ABC'
        need(f'callbacks {i} result={want}' in unwrapped,'callbacks')
    stats=Counter()
    direct=[]
    for line in observed:
        if ' init=' not in line:
            continue
        fields=dict(re.findall(r'(\w+)=([^ ]+)',line))
        calls=[int(fields[k]) for k in ('init','inflate','dict','end')]
        stats.update(dict(zip(('init','inflate','dict','end'),calls)))
        if solo:
            need(calls[1:]==[0,0,0],'unexpected call after initialization failure')
        if line.startswith('direct '):
            direct.append(line)
            name=line.split()[1]
            need(calls[0]==int(name not in ('empty-prefix','short','sixth')),'parser path')
            if solo:
                need(fields['status']=='2' and fields['output']=='-' and fields['allocations']=='-',
                     'observable early failure')
    need(len(direct)==(25 if solo else 24),'direct checks')
    need([stats[k] for k in ('init','inflate','dict','end')]==
         ([41,0,0,0] if solo else [40,43,1,40]),'trace totals')
    if not solo:
        for n,expected in [(819,4096),(820,8192),(4096,24576)]:
            need(f'direct legacy-page v=1 status=0 payload={n} output=3 allocations={expected},'
                 in unwrapped,'page rounding')
        for k,values in [('zero-grow','0,10,'),('small-grow','1,11,'),('large','50,'),
                         ('trailing','3,'),('fifth-high','3,'),('overlong','3,')]:
            need(any(r.startswith('direct '+k+' ') and r.endswith('output=3 allocations='+values)
                     for r in unwrapped),'length control '+k)
    for r in fixtures:
        v=r['version']
        signature=f'direct sst v={v} status={2 if solo else 0} payload={r["payload"]} output='
        expected='- allocations=-' if solo else f'{r["size"]} allocations={r["hint"]},'
        need(signature+expected in unwrapped,'native table decode')
        for tag,damage,verify in [(0,0,1),(2,0,1),(2,0,0),(2,1,1),(2,1,0)]:
            want='checksum' if damage and verify else ('zlib-corruption' if tag and solo else 'ok')
            count=int(tag==2 and want!='checksum')
            need(any(s.startswith(f'get v={v} tag={tag} damage={damage} verify={verify} '
                                  f'status={want} init={count} ') for s in observed),'read precedence')
        if v>=2:
            for repaired,want in enumerate(('checksum','zlib-corruption')):
                need(f'bad-prefix v={v} repaired={repaired} status={want} init=0 inflate=0 dict=0 end=0'
                     in observed,'prefix precedence')
    return dict(direct=len(direct),point_reads=30,damaged_prefix_reads=8,
                compressed_index=1,callbacks=4,calls=dict(stats))


def main():
    parser=argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--objects',type=Path,help='also require a fresh native.sh output directory')
    parser.add_argument('--export',type=Path)
    args=parser.parse_args()
    need(uc.SHA256==DIGEST,'wrong digest')
    image=uc.load_target()
    files,spans,calls,_,insns,rodata,fields=blocks['code'](image)
    switch=blocks['dispatch'](image,insns,rodata)
    receivers=blocks['receivers'](image,insns,fields)
    previous=json.loads((BLOCK/'records.json').read_bytes())
    for name,value in [('compiler_files',files),('fdes',spans),('calls',calls),
                       ('receivers',receivers),('dispatch',switch)]:
        need(previous[name]==value,'blocks41 baseline '+name)
    built,fixups=compiler(image,insns)
    path=link_path(image,insns,switch,fixups)
    fixtures=tables()
    trials={k:native(k,fixtures) for k in ['solo','hosted']}
    results=dict(target_sha256=DIGEST,inputs=native_inputs(args.objects),
                 prior={str(f):sha(f.read_bytes()) for f in
                        [BLOCK/'verify.py',BLOCK/'records.json',ZLIB/'linked-comparison.json',
                         ZLIB/'linked-code.bin',ROCKS/'linked-comparison.json',ROCKS/'linked-code.bin']},
                 linked=built,fixups=len(fixups),path=path,fixtures=fixtures,runs=trials)
    out=(json.dumps(results,indent=2,sort_keys=True)+'\n').encode()
    if args.export:
        args.export.write_bytes(out)
    else:
        need((P/'records.json').read_bytes()==out,'record drift')
    print('Linux x86-64 node #115',DIGEST)
    print('Capstone',capstone.__version__,'prior reach',len(spans),'native FDEs,',len(calls),'edges')
    print('Fresh',sum(x['length'] for x in built.values() if 'source' in x),
          'bytes, 3 complete FDEs,',len(fixups),'placements, no masks, all shifted controls rejected')
    print('Tag 2 arms',path['dispatch'],'checked instructions',path['checked_instructions'])
    print('Initialization',path['stream'])
    for key,values in trials.items():
        print(key,values)
    print('Six valid raw streams, both framings and checksum priority verified')
    print('records.json',sha(out))


if __name__=='__main__':
    main()
