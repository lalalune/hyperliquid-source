"""Storage's table reader, dictionaries, native codec calls and frame dispatch."""
import importlib.util
import json
from collections import Counter
from pathlib import Path
from struct import pack,unpack_from
import sys
import capstone as cs
from objects43 import HERE,digest,require,encode

sys.path.insert(0,'tools')
import unwind_compare_115 as uw

TARGET='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ROOT=Path('research/work-items')
PRIOR=ROOT/'RE-009-i3910-blocks41'
MODEL='fc050e5a630749731240bc9ec1d78b7305221bf4f1425bbc55f8a7e30af03dad'
PACKETS=('rocksdb-snappy-source-link','rocksdb-snappy-text-tail','zstd-source-link',
         'zstd-tail-link','zstd-text-tail','vendor-census')
BLOCK=0x616c010
MULTI=0x628cec0
NEW={
    0x616c010:'UncompressBlockData',0x616d030:'UncompressSerializedBlock',
    0x628dee0:'ZSTD_decompress_usingDict',0x628cec0:'ZSTD_decompressMultiFrame',
    0x628cc30:'ZSTD_decompressBegin_usingDict',0x628afe0:'ZSTD_decodeFrameHeader',
    0x628c3d0:'ZSTD_getFrameHeader_advanced',0x62aa0a0:'ZSTD_decompressBlock_internal',
    0x620dd50:'ZSTD_versionNumber',0x620dd60:'ZSTD_isError'}
ROOTS={
    0x60fe6a0:'UncompressionDict12GetEmptyDict',
    0x611fb10:'BlockBasedTable4Open',0x611ea20:'PrefetchIndexAndFilterBlocks',
    0x61562e0:'UncompressionDictReader6Create',0x6155ff0:'GetOrReadUncompressionDictionary',
    0x6155d40:'ReadUncompressionDictionary',0x6113ec0:'RetrieveBlockINS_17UncompressionDict',
    0x6100ea0:'ReadAndParseBlockFromFileINS_17UncompressionDict',0x612abb0:'BlockCreateContext6Create',
    0x6108fd0:'NewDataBlockIterator',0x6108b70:'RetrieveBlockINS_11Block_kData',
    0x6100110:'ReadAndParseBlockFromFileINS_11Block_kData',0x6107ff0:'MaybeReadBlockAndLoadToCache',
    0x61572d0:'BlockFetcher17ReadBlockContents',0x61c1e10:'GetCachedZSTDUncompressData',
    0x61c1f10:'ReturnCachedZSTDUncompressData',0x61c2120:'CompressionContextCache8Instance',
    0x628c0b0:'ZSTD_createDCtx',0x628c1e0:'ZSTD_freeDCtx',0x61bd4f0:'GetVarint32PtrFallback',
    0x61cf670:'StatusC2',0x5d8b3c0:'CompressionTypeToString',0x628c970:'ZSTD_loadDEntropy',
    0x620dd70:'ZSTD_getErrorCode',0x62a9760:'ZSTD_getcBlockSize',
    0x62aa6a0:'ZSTD_checkContinuity',0x628c6e0:'ZSTD_getFrameContentSize',**NEW}
# Each pair gives the legacy frame-size call and the decode call.
LEGACY={1:(0x628dcb1,0x628dd36),2:(0x628d961,0x628dd06),
        3:(0x628da00,0x628db4e),4:(0x628da30,0x628dade),
        5:(0x628d990,0x628daa6),6:(0x628da10,0x628dbb6),7:(0x628da20,0x628dc26)}
EDGES={
    0x6109a50:0x60fe6a0,0x612abc5:0x63f0dd0,
    0x61208de:0x611ea20,0x611f594:0x61562e0,0x61564fc:0x6155d40,0x6109170:0x6155ff0,
    0x615619e:0x6155d40,0x6155dbc:0x6113ec0,0x6114016:0x6100ea0,0x6101165:0x61572d0,
    0x610117d:0x612abb0,0x61091fd:0x6108b70,0x61093f9:0x6108b70,0x6108cdf:0x6100110,
    0x6108e34:0x6107ff0,0x61003d8:0x61572d0,0x61089f5:0x61572d0,
    0x6158bf8:0x61c2120,0x6158c11:0x61c1e10,0x61c1e90:0x628c0b0,0x61c1eec:0x628c0b0,
    0x6158834:0x61c1f10,0x6158918:0x628c1e0,0x615956a:0x628c1e0,
    0x6158797:0x616d030,0x616d054:BLOCK,0x616c137:0x61bd4f0,
    0x616c1c6:0x628dee0,0x616c43a:0x620dd50,0x616c34c:0x5d8b3c0,0x616c39b:0x61cf670,
    0x616c46a:0x5d8b3c0,0x616c4b9:0x61cf670,0x628deee:MULTI,0x628d248:0x628cc30,
    0x628cd4f:0x628c970,0x628cf92:0x62aa6a0,0x628d026:0x628afe0,0x628d07f:0x62a9760,
    0x628d432:0x62aa0a0,0x628db01:0x628c6e0,0x628d7ee:0x620dd70,
    0x628d0fd:0x63f0a70,0x628d29c:0x63f0a90,0x616cd21:0x63f0e30}
EXTERN={0x63f0dd0:'_Znwm',0x63f0a70:'memmove',0x63f0a90:'memset',0x63f0e30:'_Znam'}
# Small excerpts, one instruction at a time or a half-open range. Decode
# starts at the complete FDE's first instruction, never at a blind byte offset.
SITES=[
    (0x60fe6aa,0x60fe6ca),(0x60fe6d0,0x60fe6e3),(0x60fe703,0x60fe739),
    (0x611f532,0x611f548),0x611f5e6,0x611f5ed,
    (0x61090ef,0x610910f),0x61091a2,0x61091a5,0x61091ab,0x61091af,0x61091b2,
    (0x6109390,0x61093b9),(0x6109a50,0x6109a5d),0x6156008,0x6156031,0x6156034,(0x6155d79,0x6155d9e),0x6155dab,
    0x6100fbc,0x6100fd8,(0x612abb0,0x612ac0c),0x6108bbd,0x6108bd9,0x6108bfa,
    (0x6108cc5,0x6108ce4),0x6100196,0x610023a,0x610806a,0x6108882,0x61088a1,
    (0x615870e,0x615879c),(0x6158bf8,0x6158c69),(0x6158823,0x6158840),
    (0x6158908,0x6158920),(0x61c1e40,0x61c1e7b),(0x61c1e90,0x61c1ea3),
    (0x61c1ee5,0x61c1f03),(0x61c1f10,0x61c1f23),
    (0x616c09d,0x616c1ff),(0x616c2f5,0x616c313),(0x616c33b,0x616c3a0),
    (0x616c41f,0x616c459),0x616c486,0x616c4ab,(0x616caa8,0x616cabf),
    (0x616cd10,0x616cd40),(0x616ce47,0x616ce5a),(0x616cf99,0x616cfb5),
    (0x61bd4f0,0x61bd53b),(0x620dd50,0x620dd5a),(0x620dd60,0x620dd6e),
    (0x628dee0,0x628def8),(0x628cec0,0x628cf0a),(0x628cf50,0x628cf6f),
    (0x628d238,0x628d25c),0x628ccd1,(0x628ccfa,0x628cd38),(0x628cd40,0x628cd64),
    (0x628b1f1,0x628b225),(0x628b2d1,0x628b2e8),
    (0x628d0c9,0x628d102),(0x628d120,0x628d1ac),(0x628d220,0x628d235),
    (0x628d260,0x628d2a1),(0x628d3e8,0x628d3f8),(0x628d420,0x628d444),
    (0x628d46a,0x628d4b3),(0x628d7ee,0x628d837),(0x628d9be,0x628d9fd),
    (0x628db01,0x628db2b),(0x628dcd0,0x628dce2),(0x628dda0,0x628ddb3),
    0x628de59,0x628de90,0x628dea1]


def word(data,i=0):
    return unpack_from('<i',data,i)[0]


def ro(e,p,n):
    i=e._offset('.rodata',p)
    return e.data[i:i+n]


def ingress(e):
    spec=importlib.util.spec_from_file_location('blocks41',PRIOR/'verify.py')
    old=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(old)
    files,spans,calls,excerpts,ins,rodata,fields=old.code(e)
    tests=old.receivers(e,ins,fields)
    sw=old.dispatch(e,ins,rodata)
    raw=(PRIOR/'records.json').read_bytes()
    doc=json.loads(raw)
    for key,actual in [('compiler_files',files),('fdes',spans),('calls',calls),('excerpts',excerpts),
                       ('dispatch',sw),('receivers',tests)]:
        require(doc[key]==actual,'prior ingress '+key)
    return dict(records=digest(raw),fdes=len(spans),calls=len(calls))


def sources(e):
    selected=dict(ROOTS)
    code,origin,fields,files={},{},{},{}
    for key in PACKETS:
        linked=key!='vendor-census'
        path=ROOT/('RE-002-node115-'+key)
        index=path/('linked-comparison.json' if linked else 'census.json')
        binary=path/('linked-code.bin' if linked else 'bodies.bin')
        d=json.loads(index.read_bytes())
        blob=binary.read_bytes()
        files[str(index)]=digest(index.read_bytes())
        files[str(binary)]=digest(blob)
        require((d['target_sha256'] if linked else d['target']['sha256'])==TARGET,key+' target')
        require((d['code_sha256'] if linked else d['bodies']['sha256'])==digest(blob),key+' bodies')
        # The 1.5.6 compilation supplies the legacy edge symbols. Establish
        # those names before looking up independent callee section records.
        if key=='zstd-source-link':
            r,=[row for row in d['records']if row['start']==MULTI]
            endpoints={MULTI+k-1:(n,a) for k,t,n,a,ad in r['builds'][0]['fields'] if t==4 and ad==-4}
            for version,pair in LEGACY.items():
                for pc,end in zip(pair,['findFrameSizeInfoLegacy','decompress' if version<5 else 'decompress_usingDict']):
                    symbol,q=endpoints[pc]
                    require(symbol=='ZSTDv0'+str(version)+'_'+end,'legacy method')
                    selected[q]=symbol
        for r in d['records']:
            p=r['start']
            if p not in selected or p in code: continue
            n=r['end']-p
            f=e.fdes[p]
            require(f['end']==p+n,'FDE extent '+hex(p))
            if linked:
                b,=[b for b in r['builds']if selected[p] in b['symbol']]
                name=b['symbol']
                off,want=r['offset'],r['sha256']
                require(f['fde']==r['fde'],'FDE position')
                fields[p]=b['fields']
            else:
                require(r['raw_equal'] and not r['relocations'],'unplaced census '+hex(p))
                name=r['symbol']
                off,want=r['source_offset'],r['source_body_sha256']
                fields[p]=[]
            raw=blob[off:off+n]
            require(selected[p] in name and digest(raw)==want and raw==e.body(p,n),'raw source '+hex(p))
            origin[p]=dict(packet=key,offset=off,sha256=want,symbol=name,size=n,fde=f['fde'])
            code[p]=raw
    require(origin.keys()==selected.keys(),'missing '+str([hex(q) for q in selected if q not in origin]))
    return code,origin,fields,files


def rebuild(e,code,origin,fields):
    raw=(HERE/'objects.json').read_bytes()
    require(digest(raw)==MODEL,'compiler records')
    objects=json.loads(raw)
    stats=Counter()
    tables={}
    require(set(NEW.values())==objects.keys(),'compiler symbols')
    for p,k in NEW.items():
        fresh=objects[k]
        require(fresh['symbol']==origin[p]['symbol']and fresh['size']==len(code[p]),'fresh body '+k)
        require(fresh['fields']==[[a,t,n,z]for a,t,n,_,z in fields[p]],'RELA set '+k)
        # Prior licensed source blobs are independent of the raw target
        # comparison. Undo all source relocations, check against the new
        # ET_REL body hash, then verify every linked value algebraically.
        plain=bytearray(code[p])
        for o,t,n,q,z in fields[p]:
            require(t in (2,4,9,42),'unhandled relocation')
            stats[t]+=1
            value=q+z-(p+o)
            require(word(plain,o)==value,'field '+hex(p+o))
            bad=bytearray(plain[o:o+4]);bad[0]^=1
            require(word(bad)!=value,'shifted field '+hex(p+o))
            plain[o:o+4]=bytes(4)
        require(digest(plain)==fresh['sha256'],'prelink body '+k)
        if 'table_addends' not in fresh:continue
        entries=fresh['table_addends']
        bases={q for o,t,n,q,z in fields[p]if n=='.rodata.'+fresh['symbol']}
        base,=bases
        require((base,len(entries))==((0x97ba60,130)if p==BLOCK else(0x982e44,10)),'table extents')
        expected=b''.join(pack('<i',p+a-base-4*i) for i,a in enumerate(entries))
        actual=ro(e,base,len(expected))
        require(actual==expected,'signed switch words')
        for i in range(len(entries)):
            bad=bytearray(expected)
            bad[4*i]^=1
            require(bad!=actual,'mutation '+str(i))
        count=len(entries)//2
        for j in range(2):
            ptr=base+4*j*count
            dest=[ptr+word(actual,(j*count+i)*4)for i in range(count)]
            if p==BLOCK:require([i for i,x in enumerate(dest)if x==0x616c0f0]==[7,64],'Zstd slots')
            else:
                required=[[0x628da00,0x628da30,0x628d990,0x628da10,0x628da20],
                          [0x628db30,0x628dac0,0x628da50,0x628db60,0x628dbd0]]
                require(dest==required[j],'legacy slots')
            tables[hex(ptr)]=[hex(x)for x in dest]
    return dict(code_relocations={str(k):v for k,v in stats.items()},tables=tables)


def imports(e):
    """Bind each external stub through its own .rela.plt and dynamic symbol."""
    from elftools.elf.elffile import ELFFile
    items={}
    with Path(uw.TARGET).open('rb') as handle:
        elf=ELFFile(handle)
        rel=elf.get_section_by_name('.rela.plt')
        dyn=elf.get_section(rel['sh_link'])
        for pc,name in EXTERN.items():
            offset=e._offset('.plt',pc)
            raw=e.data[offset:offset+16]
            require(raw[:2]==bytes.fromhex('ff25') and raw[6]==104,'PLT stub')
            slot=pc+6+word(raw,2)
            index=word(raw,7)
            row=rel.get_relocation(index)
            require(row['r_offset']==slot and row['r_info_type']==7 and row['r_addend']==0,
                    'jump slot')
            require(dyn.get_symbol(row['r_info_sym']).name==name,'PLT name')
            require(rel.get_relocation(index+1)['r_offset']!=slot,'adjacent PLT entry')
            items[hex(pc)]=[hex(slot),index,name]
    return items


def empty_dict(code,fields):
    slots={}
    for p in [0x60fe6a0,0x6108fd0,0x6155d40]:
        for off,ty,name,addr,add in fields[p]:
            if not name.endswith("UncompressionDict12GetEmptyDictEvE10empty_dict"): continue
            require(ty==42 and add==-4 and code[p][off-2]==0x8d,'dictionary LEA')
            expected=0x6500190 if name.startswith('_ZGV') else 0x65001a0
            require(addr==expected==p+off+4+word(code[p],off),'dictionary reference')
            slots[hex(p+off-3)]=[hex(p),hex(addr),name]
    require(Counter(x[1] for x in slots.values())=={'0x6500190':7,'0x65001a0':6},
            'guard and shared empty object')
    return slots


def inspect(e):
    upstream=ingress(e)
    code,names,fields,files=sources(e)
    fresh=rebuild(e,code,names,fields)
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
    ins={}
    calls={}
    edges=dict(EDGES)
    for pair in LEGACY.values():
        for pc in pair:
            q,=[a for o,k,n,a,d in fields[MULTI]if MULTI+o-1==pc]
            edges[pc]=q
    for p,data in code.items():
        last=p
        for pc,n,op,args in md.disasm_lite(data,p):
            require(pc==last,'bad decode')
            last+=n
            ins[pc]=(p,(op+' '+args).strip())
            if pc not in edges: continue
            q=edges[pc]
            require(op=='call'and n==5 and data[pc-p]==232,'direct call '+hex(pc))
            require(pc+5+word(data,pc-p+1)==q,'direct operand')
            bad=bytearray(data[pc-p:pc-p+5]);bad[1]^=1
            require(pc+5+word(bad,1)!=q,'shifted call')
            sym,=[s for off,t,s,a,add in fields[p]if p+off-1==pc and a==q and add==-4 and t in (2,4)]
            want=EXTERN[q]if q in EXTERN else names[q]['symbol']
            require(sym.removeprefix('.text.').replace('StatusC1','StatusC2')==want,'callee '+sym+' vs '+want)
            calls[hex(pc)]=[hex(p),hex(q),sym]
        require(last==p+len(data),'short decode '+hex(p))
    require(len(calls)==len(edges),'incomplete call set')
    texts={}
    for addr,name in [(0x616c38d,'Corrupted compressed block contents'),
                      (0x616c4ab,'Unsupported compression method for this build'),
                      (0x5d8b480,'ZSTD'),(0x5d8b498,'ZSTDNotFinal')]:
        raw=e.body(addr,7)
        dest=addr+7+word(raw,3)
        require(raw[:2]==b'\x48\x8d' and ro(e,dest,len(name)+1)==name.encode()+b'\0',name)
        texts[hex(addr)]=[hex(dest),name]
    labels=0x96d4f0
    for tag,site in [(7,0x5d8b480),(64,0x5d8b498)]:
        require(labels+word(ro(e,labels+4*tag,4))==site,'error label table')
        require(labels+word(ro(e,labels+4*(tag-1),4))!=site,'neighboring label')
    samples={}
    for site in SITES:
        if isinstance(site,int):
            require(site in ins,'bad excerpt '+hex(site))
            samples[hex(site)]=ins[site][1]
        else:
            lo,hi=site
            require(lo in ins,'bad excerpt '+hex(lo))
            for pc in sorted(x for x in ins if lo<=x<hi):samples[hex(pc)]=ins[pc][1]
    require([ins[p][1]for p in (0x615872b,0x615873a,0x616c1c6,0x616c1cb,0x616c1d4,0x616c1f7)]==
            ['cmp al, 7','cmp al, 0x40','call 0x628dee0','mov qword ptr [rbp - 0xf0], rax',
             'cmp qword ptr [rbp - 0xf8], 0','mov qword ptr [rbx + 8], rcx'],'result publication')
    require(all(x not in [a for off,t,n,a,d in fields[BLOCK]] for x in
                [0x620dd60,0x628c6e0]),'unexpected wrapper test')
    version=unpack_from('<I',code[0x620dd50],5)[0]
    require(version==10506 and ins[0x616c44d][1]=='cmp edx, 0x31f','codec version')
    return dict(target=TARGET,version=version,ingress=upstream,inputs=files,compiler=fresh,imports=imports(e),
                empty=empty_dict(code,fields),
                bodies={hex(p):v for p,v in names.items()},calls=calls,text=texts,
                legacy={v:[hex(x)for x in pair]for v,pair in LEGACY.items()},instructions=samples)
